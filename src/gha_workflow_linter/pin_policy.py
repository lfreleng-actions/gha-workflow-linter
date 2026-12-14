# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Collect action pins and check the repository's offline pin policy."""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass
from functools import cache
from importlib import import_module
from io import StringIO
from pathlib import Path
import re
import stat
from subprocess import SubprocessError
import tokenize
from typing import TYPE_CHECKING, NamedTuple

from tree_sitter import Language, Parser
import yaml

from .action_call_scanner import ActionCallPatterns
from .allow_list_check import UNKNOWN_ORG_REASON, resolve_workflow_org
from .allow_list_scanner import AllowListScanner
from .config import PIN_POLICY_PATH, load_pin_policy
from .directives import Directive, parse_trailing_comment
from .git_ignored import IgnoreIndex, tracked_files
from .models import pin_policy_identity
from .pin_policy_rules import (
    PinPolicyFinding,
    coupled_findings,
    minimum_findings,
    pin_lines,
    standalone_comment,
    suppression,
)
from .shell import _yaml
from .shell._discovery import SCRIPT_SUFFIXES
from .shell._tree import BASH, has_exact_heredoc_end

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

    from tree_sitter import Node

    from .pin_policy_rules import CommentSpans, HeaderLocations
    from .scanner import WorkflowScanner

_COPY_LIMIT = 1024 * 1024
_SHA = re.compile(r"(?<![0-9a-f])[0-9a-f]{40}(?![0-9a-f])", re.IGNORECASE)
_LOCK_NAMES = {
    "package-lock.json",
    "npm-shrinkwrap.json",
    "pnpm-lock.yaml",
    "go.sum",
}
_MARKDOWN = {".md", ".markdown", ".mdown", ".mkd", ".mkdn", ".mdx"}

_ALL_COMMENT_MARKERS = ("#", "//", "--", ";")
_COMMENT_MARKERS_BY_SUFFIX = {
    suffix: markers
    for markers, suffixes in (
        (("#",), ".fish .ps1 .rb .zsh"),
        (("//",), ".c .cc .cpp .cs .h .hpp .java .rs"),
        (("--",), ".lua .sql"),
        ((";",), ".asm .el .lisp"),
        (("#", ";"), ".ini"),
    )
    for suffix in suffixes.split()
}
_LINE_MARKER = r"(?P<marker>//|--|[#;])"

# Consume unterminated strings too, including a final unpaired backslash.
_COMMENT = re.compile(
    r""" "(?:[^"\\]|\\.)*(?:"|\\?$) | '(?:[^'\\]|\\.)*(?:'|\\?$) | """
    + _LINE_MARKER,
    re.VERBOSE,
)
# Rust lifetimes and labels have no closing apostrophe; characters do.
_RUST_COMMENT = re.compile(
    r"'[^\W\d]\w*(?![\w']) |" + _COMMENT.pattern, re.VERBOSE
)
_PRECEDING = re.compile(r"^\s*" + _LINE_MARKER + r"(?P<body>.*)$")
_PYTHON_SUFFIXES = {".py", ".pyi"}
_JS_SUFFIXES = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_YAML_SUFFIXES = {".yaml", ".yml"}
_PARSED_COPY_SUFFIXES = (
    _PYTHON_SUFFIXES
    | _JS_SUFFIXES
    | _YAML_SUFFIXES
    | {*SCRIPT_SUFFIXES, ".go", ".toml"}
)

_GO_TOKEN = re.compile(r"""//|/\*|[`"']""")
# Interpreted strings and runes end at a newline; raw strings do not.
_GO_TOKEN_END = {
    "/*": re.compile(r"\*/"),
    "`": re.compile("`"),
    '"': re.compile(r'\\.|"|\n'),
    "'": re.compile(r"\\.|'|\n"),
}

_TOML_TOKEN = re.compile(r"""#|"{3}|'{3}|["']""")
_TOML_STRING_END = {
    '"': re.compile(r'\\.|"'),
    "'": re.compile("'"),
    '"""': re.compile(r'\\.|"{3,5}'),
    "'''": re.compile("'{3,5}"),
}


@dataclass(frozen=True)
class PinPolicyResult:
    """Findings and input problems from one repository."""

    root: Path
    findings: list[PinPolicyFinding]
    problems: list[str]
    verify: bool
    invalid_config: bool = False

    def has_findings(self) -> bool:
        """Whether at least one unsuppressed finding remains."""
        return any(not finding.suppressed for finding in self.findings)


class _PinSource(NamedTuple):
    sha: str
    action: str
    comment: str | None


def _steps(node: yaml.Node | None) -> Iterator[yaml.Node]:
    steps = _yaml.child(node, "steps")
    if isinstance(steps, yaml.SequenceNode):
        yield from steps.value


def _call_mappings(node: yaml.Node | None) -> Iterator[yaml.Node]:
    jobs = _yaml.child(node, "jobs")
    if isinstance(jobs, yaml.MappingNode):
        for _, job in jobs.value:
            yield job
            yield from _steps(job)
    yield from _steps(_yaml.child(node, "runs"))


def _use_pairs(
    node: yaml.Node | None,
) -> Iterator[tuple[yaml.ScalarNode, yaml.ScalarNode]]:
    for mapping in _call_mappings(node):
        if not isinstance(mapping, yaml.MappingNode):
            continue
        for key, value in mapping.value:
            if (
                isinstance(key, yaml.ScalarNode)
                and key.value == "uses"
                and isinstance(value, yaml.ScalarNode)
            ):
                yield key, value


def _action_pins(path: Path, relative: str) -> Iterator[PinPolicyFinding]:
    text = path.read_text(encoding="utf-8")
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if root is None:
        return
    lines = _yaml.split_lines(text)
    columns = dict(_yaml.comment_columns(lines, (root,)))
    for key, value in _use_pairs(root):
        index = key.start_mark.line
        coordinate = value.value.strip()
        if not ActionCallPatterns.COMMIT_SHA_PATTERN.fullmatch(
            coordinate.rpartition("@")[2]
        ):
            continue
        call = ActionCallPatterns.parse_action_call(
            f"uses: {coordinate}", index + 1
        )
        if call is None:
            continue
        action = pin_policy_identity(f"{call.organization}/{call.repository}")
        column = columns.get(index)
        comment = lines[index][column:] if column is not None else None
        above = lines[index - 1] if index - 1 in columns else None
        yield PinPolicyFinding(
            "PP001",
            relative,
            index + 1,
            action,
            call.reference.lower(),
            parse_trailing_comment(comment).version,
            suppression(comment, above),
        )


def _agreement(pins: Iterable[PinPolicyFinding]) -> list[PinPolicyFinding]:
    grouped: dict[str, list[PinPolicyFinding]] = defaultdict(list)
    for pin in pins:
        grouped[pin.action].append(pin)
    return [
        pin
        for group in grouped.values()
        if len({pin.sha for pin in group}) > 1
        for pin in group
    ]


def _supplemental_paths(
    root: Path,
    scanner: WorkflowScanner,
    problems: list[str],
) -> set[Path]:
    supplemental: set[Path] = set()
    ignored = scanner.ignored_paths(root)
    for pattern in scanner.config.allow_list.extra_globs:
        errors: list[str] = []
        try:
            for match in ignored.glob(root, pattern, onerror=errors.append):
                if not ignored.ignores(match, on_link_error=errors.append):
                    supplemental.add(match)
        except (OSError, ValueError, RuntimeError) as error:
            errors.append(str(error))
        problems.extend(
            f"allow_list.extra_globs {pattern!r}: {message}"
            for message in dict.fromkeys(errors)
        )
    return supplemental


def _allow_list_pins(
    root: Path,
    scanner: WorkflowScanner,
    files: list[Path],
    problems: list[str],
) -> Iterator[PinPolicyFinding]:
    if not files:
        return
    settings = scanner.config.allow_list
    org = resolve_workflow_org(
        root,
        configured=settings.org,
        use_environment=settings.use_environment_org,
    )
    allow_list = AllowListScanner(
        scanner.config,
        org,
        key_patterns=settings.key_patterns,
        filename=settings.filename,
    )
    for path in files:
        for pin in allow_list.scan_file(path):
            spec = pin.spec
            if ActionCallPatterns.COMMIT_SHA_PATTERN.fullmatch(spec.ref):
                location = spec.source.subpath or settings.filename
                yield PinPolicyFinding(
                    "PP003",
                    path.relative_to(root).as_posix(),
                    pin.line_number,
                    f"{spec.host_org}/{spec.repo}//{location}",
                    spec.ref.lower(),
                    pin.version_comment,
                    (pin.suppression_reason or "")
                    if Directive.PIN_POLICY_OK in pin.directives
                    else None,
                )
        for line, ref in sorted(allow_list.unresolved_org_refs):
            if ActionCallPatterns.COMMIT_SHA_PATTERN.fullmatch(ref):
                problems.append(
                    f"{path.relative_to(root)}:{line}: {UNKNOWN_ORG_REASON}"
                )


def _copy_excluded(path: Path) -> bool:
    return (
        path.parts[0] in {"examples", "LICENSES"}
        or "fixtures" in path.parts
        or path.suffix.lower() in _MARKDOWN | {".lock"}
        or path.name in _LOCK_NAMES
    )


def _copy_text(path: Path) -> str:
    info = path.lstat()
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_size > _COPY_LIMIT
        or path.resolve() != path
    ):
        return ""
    with path.open("rb") as stream:
        data = stream.read(_COPY_LIMIT + 1)
    if len(data) > _COPY_LIMIT or b"\0" in data:
        return ""
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return ""


def _python_comments(text: str) -> Iterator[tuple[int, int, str]]:
    try:
        for token in tokenize.generate_tokens(StringIO(text).readline):
            if token.type == tokenize.ERRORTOKEN and token.string in {"'", '"'}:
                # An unterminated string cannot authorize a suppression.
                return
            if token.type == tokenize.COMMENT:
                yield token.start[0], token.start[1], token.string[1:]
    except (tokenize.TokenError, IndentationError):
        # Keep copies after malformed input unsuppressed, not falsely clean.
        return


@cache
def _javascript_language(suffix: str) -> Language:
    capsule: object
    if suffix in {".ts", ".mts", ".cts", ".tsx"}:
        typescript = import_module("tree_sitter_typescript")
        capsule = (
            typescript.language_tsx()
            if suffix == ".tsx"
            else typescript.language_typescript()
        )
    else:
        capsule = import_module("tree_sitter_javascript").language()
    return Language(capsule)


def _line_comment_nodes(
    root: Node, source: bytes, marker: bytes
) -> Iterator[Node]:
    pending = list(reversed(root.named_children))
    while pending:
        node = pending.pop()
        if node.has_error:
            # Recovery can treat text after an open quote as code.
            return
        if node.type == "heredoc_redirect" and not has_exact_heredoc_end(
            source, node
        ):
            return
        if node.type == "comment" and source.startswith(
            marker, node.start_byte
        ):
            yield node
        pending.extend(reversed(node.named_children))


def _tree_comments(
    text: str, language: Language, marker: bytes
) -> Iterator[tuple[int, int, str]]:
    source = text.encode()
    root = Parser(language).parse(source).root_node
    # Use the copy scan's line boundaries, not the parser's LF-only rows.
    lines = iter(text.splitlines(keepends=True))
    start = end = number = 0
    for node in _line_comment_nodes(root, source, marker):
        while end <= node.start_byte:
            start = end
            end += len(next(lines).encode())
            number += 1
        column = len(source[start : node.start_byte].decode())
        body = source[node.start_byte + len(marker) : node.end_byte].decode()
        yield number, column, body


def _toml_comments(text: str) -> Iterator[tuple[int, int, str]]:
    quote = None
    for number, line in enumerate(text.split("\n"), 1):
        offset = 0
        while True:
            pattern = _TOML_STRING_END[quote] if quote else _TOML_TOKEN
            token = pattern.search(line, offset)
            if token is None:
                break
            offset = token.end()
            if quote:
                if token[0][0] == quote[0]:
                    quote = None
            elif token[0] == "#":
                yield number, token.start(), line[offset:].rstrip("\r")
                break
            else:
                quote = token[0]
        if quote in {'"', "'"}:
            return


def _go_comments(text: str) -> Iterator[tuple[int, int, str]]:
    # Number lines as the copy scan does, not by Go's LF-only rule.
    lines = text.splitlines(keepends=True)
    starts = [0]
    for line in lines:
        starts.append(starts[-1] + len(line))
    offset = 0
    while token := _GO_TOKEN.search(text, offset):
        if token[0] == "//":
            number = bisect_right(starts, token.start())
            start = starts[number - 1]
            end = start + len(lines[number - 1].splitlines()[0])
            yield number, token.start() - start, text[token.end() : end]
            offset = text.find("\n", token.end())
            if offset < 0:
                return
            continue
        closing = _GO_TOKEN_END[token[0]]
        position = token.end()
        while (found := closing.search(text, position)) and found[0].startswith(
            "\\"
        ):
            position = found.end()
        if found is None or found[0] == "\n":
            # An unterminated literal cannot authorize a suppression.
            return
        offset = found.end()


def _yaml_comments(text: str) -> Iterator[tuple[int, int, str]]:
    try:
        roots = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        # Keep copies in malformed YAML unsuppressed, not falsely clean.
        return
    lines = _yaml.split_lines(text)
    for index, column in _yaml.comment_columns(lines, roots):
        yield index + 1, column, lines[index][column + 1 :]


def _copy_comments(text: str, suffix: str) -> CommentSpans | None:
    if suffix in _PYTHON_SUFFIXES:
        spans = _python_comments(text)
    elif suffix in _JS_SUFFIXES:
        spans = _tree_comments(text, _javascript_language(suffix), b"//")
    elif suffix in SCRIPT_SUFFIXES:
        spans = _tree_comments(text, BASH, b"#")
    elif suffix == ".toml":
        spans = _toml_comments(text)
    elif suffix == ".go":
        spans = _go_comments(text)
    elif suffix in _YAML_SUFFIXES:
        spans = _yaml_comments(text)
    else:
        return None
    return {number: (column, body) for number, column, body in spans}


def _copy_suppression(
    line: str,
    previous: str,
    suffix: str,
    number: int,
    comments: CommentSpans,
) -> str | None:
    if suffix in _PARSED_COPY_SUFFIXES:
        comment = comments.get(number)
        return suppression(
            comment[1] if comment else None,
            standalone_comment(previous, comments.get(number - 1)),
        )
    markers = _COMMENT_MARKERS_BY_SUFFIX.get(suffix, _ALL_COMMENT_MARKERS)
    pattern = _RUST_COMMENT if suffix == ".rs" else _COMMENT
    marker = next(
        (m for m in pattern.finditer(line) if m["marker"] in markers), None
    )
    above = _PRECEDING.match(previous)
    return suppression(
        line[marker.end() :] if marker else None,
        f"#{above['body']}" if above and above["marker"] in markers else None,
    )


def _copies(
    path: str,
    text: str,
    sources: dict[str, _PinSource],
    headers: set[tuple[int, int]] | None,
) -> Iterator[PinPolicyFinding]:
    suffix = Path(path).suffix.lower()
    comments: CommentSpans | None = None
    previous = ""
    for number, line in enumerate(pin_lines(text, suffix), 1):
        matched = sources.keys() & {
            match[0].lower()
            for match in _SHA.finditer(line)
            if not headers or (number, match.start()) not in headers
        }
        if matched:
            if comments is None:
                comments = _copy_comments(text, suffix) or {}
            suppressed = _copy_suppression(
                line, previous, suffix, number, comments
            )
            for sha in sorted(matched):
                source = sources[sha]
                yield PinPolicyFinding(
                    "PP002",
                    path,
                    number,
                    source.action,
                    sha,
                    source.comment,
                    suppressed,
                )
        previous = line


def _copy_sources(pins: Iterable[PinPolicyFinding]) -> dict[str, _PinSource]:
    grouped: dict[str, set[tuple[str, str]]] = defaultdict(set)
    for pin in pins:
        if pin.sha is not None:
            grouped[pin.sha].add((pin.action, pin.comment or ""))
    return {
        sha: _PinSource(
            sha,
            ", ".join(sorted({name for name, _ in origins})),
            ", ".join(sorted({comment for _, comment in origins if comment}))
            or None,
        )
        for sha, origins in grouped.items()
    }


def _check_copies(
    root: Path,
    scanner: WorkflowScanner,
    sources: dict[str, _PinSource],
    source_paths: set[Path],
    problems: list[str],
    headers: HeaderLocations,
) -> Iterator[PinPolicyFinding]:
    if not sources:
        return
    try:
        paths = tracked_files(root, timeout=scanner.config.git.timeout_seconds)
    except (OSError, SubprocessError) as error:
        problems.append(f"git tracked-file listing: {error}")
        return
    action_names = {f"action{ext}" for ext in scanner.config.scan_extensions}
    for path in paths:
        relative = path.relative_to(root)
        if (
            path in source_paths
            or path.name in action_names
            or _copy_excluded(relative)
            or scanner._should_exclude_file(path, relative_path=relative)
        ):
            continue
        try:
            name = relative.as_posix()
            yield from _copies(
                name, _copy_text(path), sources, headers.get(name)
            )
        except (FileNotFoundError, NotADirectoryError):
            # A sparse checkout or a file deleted since the index was staged.
            continue
        except (OSError, RuntimeError) as error:
            problems.append(f"{relative}: {error}")


def repository_root(path: Path, *, timeout: int) -> Path:
    """Resolve the checkout pin policy reads, even for nested lint targets."""
    root = path.resolve()
    return IgnoreIndex(timeout).top(root) or root


def scan_repository(
    root: Path, scanner: WorkflowScanner, *, verify: bool
) -> PinPolicyResult:
    """Compare call sites and search the Git index's files in the working tree."""
    root = repository_root(root, timeout=scanner.config.git.timeout_seconds)
    discovery_start = len(scanner.discovery_problems)
    files = set(scanner.find_workflow_files(root))
    pins: list[PinPolicyFinding] = []
    problems = list(dict.fromkeys(scanner.discovery_problems[discovery_start:]))
    source_paths = set(files) | _supplemental_paths(root, scanner, problems)
    usable: list[Path] = []
    for path in sorted(source_paths):
        relative = path.relative_to(root).as_posix()
        try:
            if not stat.S_ISREG(path.stat().st_mode):
                continue
            found = list(_action_pins(path, relative))
        except (
            OSError,
            UnicodeDecodeError,
            yaml.YAMLError,
            RecursionError,
            RuntimeError,
        ) as error:
            problems.append(f"{relative}: {error}")
        else:
            if path in files:
                pins.extend(found)
            usable.append(path)
    findings = _agreement(pins)
    pins.extend(_allow_list_pins(root, scanner, usable, problems))
    sources = _copy_sources(pins)
    invalid_config = False
    try:
        configured = load_pin_policy(root)
    except (OSError, ValueError, yaml.YAMLError, RuntimeError) as error:
        problems.append(f"{PIN_POLICY_PATH}: {error}")
        configured = None
        invalid_config = True
    headers: HeaderLocations = {}
    configured_findings: list[PinPolicyFinding] = []
    if configured is not None:
        policy, text, node = configured
        configured_findings.extend(minimum_findings(pins, policy.minimums))
        if policy.couplings:
            couplings, headers = coupled_findings(
                root, policy, text, node, pins, parse_comments=_copy_comments
            )
            configured_findings.extend(couplings)
    findings.extend(
        _check_copies(root, scanner, sources, source_paths, problems, headers)
    )
    findings.extend(configured_findings)
    return PinPolicyResult(root, findings, problems, verify, invalid_config)
