# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Check minimums and coupled provenance without resolving remote refs."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
import re
import stat
from typing import TYPE_CHECKING

import yaml

from .config import PIN_POLICY_PATH
from .directives import Directive, find_suppression
from .models import pin_policy_identity
from .shell import _yaml
from .version_utils import parse_pin_version

CopyExemptions = dict[str, set[tuple[int, int]]]
CommentSpans = dict[int, tuple[int, str]]

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator
    from pathlib import Path

    from .models import PinPolicyConfig, PinPolicyCoupling
    from .pin_policy_mirrors import PinSite

    CommentParser = Callable[[str, str], CommentSpans | None]

_VENDORED = re.compile(
    r"""^[ \t]*[^\w\s"'`]+[ \t]*vendored from (?P<action>[^@\s]+)@"""
    r"(?P<sha>[0-9A-Fa-f]{40})(?=$|[ \t\r]|--!?>|\*/|\*\))"
)
# HTML also ends a comment at "--!>", so accept it beside "-->".
_COMMENT_END = re.compile(r"\s*(?:--!?>|\*/|\*\))\s*$")
_DIRECTIVE_MARKER = re.compile(r"^[ \t]*[^\w\s\"'`]+[ \t]*")


@dataclass(frozen=True)
class PinPolicyFinding:
    """A finding and its anchor, with optional rule-specific details."""

    rule: str
    path: str
    line: int
    action: str
    sha: str | None
    comment: str | None
    suppression: str | None = None
    minimum: str | None = None
    coupled_path: str | None = None
    message: str | None = None
    expected_sha: str | None = None
    expected_comment: str | None = None
    site: PinSite | None = None
    sha_location: tuple[int, int] | None = None
    yaml_comment_line: int | None = None
    yaml_comment_fallback_line: int | None = None
    value_versions: frozenset[str | None] = frozenset()

    @property
    def suppressed(self) -> bool:
        """Whether a pin-policy directive covers this line."""
        return self.suppression is not None


def suppression(comment: str | None, above: str | None) -> str | None:
    """Return the reason for an applicable pin-policy directive, if any."""
    found = find_suppression(comment=comment, preceding_line=above)
    if found is None or Directive.PIN_POLICY_OK not in found.directives:
        return None
    return found.reason or ""


def standalone_comment(line: str, span: tuple[int, str] | None) -> str | None:
    """Normalize a parsed standalone line comment for directive parsing."""
    if span is not None and not line[: span[0]].strip():
        return f"#{span[1]}"
    return None


def pin_lines(text: str, suffix: str) -> list[str]:
    """Use the same line numbering for copy matches and provenance."""
    if suffix in {".py", ".pyi", ".toml"}:
        return text.split("\n")
    if suffix in {".yaml", ".yml"}:
        return _yaml.split_lines(text)
    return text.splitlines()


def minimum_findings(
    pins: Iterable[PinPolicyFinding], minimums: dict[str, str]
) -> Iterator[PinPolicyFinding]:
    """Report each configured pin without a version at or above its floor."""
    versions = {
        key: parse_pin_version(value) for key, value in minimums.items()
    }
    for pin in pins:
        action = pin_policy_identity(pin.action)
        floor = versions.get(action)
        if floor is None:
            continue
        if pin.comment is None:
            message = "no version comment"
        else:
            try:
                version = parse_pin_version(pin.comment)
            except ValueError:
                message = "version comment is not vX.Y.Z or X.Y.Z"
            else:
                if version >= floor:
                    continue
                message = "version is below the minimum"
        yield replace(
            pin,
            rule="PP003",
            action=action,
            minimum=minimums[action],
            message=message,
        )


@dataclass(frozen=True)
class _Header:
    sha: str
    line: int
    column: int
    suppression: str | None


def _preceding_header_comment(
    lines: list[str], index: int, comments: CommentSpans | None
) -> str | None:
    if not index:
        return None
    previous = lines[index - 1]
    if comments is not None:
        return standalone_comment(previous, comments.get(index))
    if marker := _DIRECTIVE_MARKER.match(previous):
        return "#" + _COMMENT_END.sub("", previous[marker.end() :])
    return None


def _read_header(
    path: Path, action: str, parse_comments: CommentParser
) -> _Header | None:
    if not stat.S_ISREG(path.lstat().st_mode) or path.resolve() != path:
        raise ValueError("not a regular file inside the repository")
    with path.open(encoding="utf-8-sig", newline="") as stream:
        text = stream.read()
    suffix = path.suffix.lower()
    lines = pin_lines(text, suffix)
    comments = parse_comments(text, suffix)
    for index, line in enumerate(lines):
        match = _VENDORED.match(line)
        if not match or pin_policy_identity(match["action"]) != action:
            continue
        if (
            comments is not None
            and standalone_comment(line, comments.get(index + 1)) is None
        ):
            continue
        return _Header(
            match["sha"].lower(),
            index + 1,
            match.start("sha"),
            suppression(
                _COMMENT_END.sub("", line[match.start("sha") :]),
                _preceding_header_comment(lines, index, comments),
            ),
        )
    return None


def _coupling_directive(
    index: int, lines: list[str], columns: dict[int, int]
) -> str | None:
    column = columns.get(index)
    comment = lines[index][column:] if column is not None else None
    above = lines[index - 1] if index - 1 in columns else None
    return suppression(comment, above)


def _coupling_anchors(
    text: str, root: yaml.MappingNode
) -> Iterator[tuple[int, str | None]]:
    sequence = _yaml.child(root, "couplings")
    if not isinstance(sequence, yaml.SequenceNode):
        return
    lines = _yaml.split_lines(text)
    columns = dict(_yaml.comment_columns(lines, (root,)))
    for node in sequence.value:
        index = node.start_mark.line
        reason = _coupling_directive(index, lines, columns)
        if reason is None and isinstance(node, yaml.MappingNode):
            # Flattened merges list overridden keys before effective keys.
            fields = {
                _yaml.scalar(key): key.start_mark.line for key, _ in node.value
            }
            for field in sorted(set(fields.values()) - {index}):
                reason = _coupling_directive(field, lines, columns)
                if reason is not None:
                    break
        yield index + 1, reason


def _coupling_status(
    root: Path,
    coupling: PinPolicyCoupling,
    shas: set[str],
    parse_comments: CommentParser,
) -> tuple[_Header | None, str | None]:
    try:
        header = _read_header(
            root / coupling.path, coupling.action, parse_comments
        )
    except FileNotFoundError:
        return None, "file is missing"
    except (OSError, ValueError, RuntimeError) as error:
        return None, f"could not read file: {error}"
    if header is None:
        return None, "no vendored from header"
    problem = None
    if not shas:
        problem = "action has no SHA-pinned calls"
    elif len(shas) > 1:
        problem = f"pins disagree and the header records {header.sha}"
    elif header.sha not in shas:
        problem = f"header records {header.sha}"
    return header, problem


def coupled_findings(
    root: Path,
    policy: PinPolicyConfig,
    text: str,
    node: yaml.MappingNode,
    pins: Iterable[PinPolicyFinding],
    *,
    parse_comments: CommentParser,
) -> tuple[list[PinPolicyFinding], CopyExemptions]:
    """Check declared provenance and return the SHA locations PP002 may skip."""
    by_action: dict[str, set[str]] = defaultdict(set)
    for pin in pins:
        if pin.sha is not None:
            by_action[pin_policy_identity(pin.action)].add(pin.sha)
    anchors = _coupling_anchors(text, node)
    findings: list[PinPolicyFinding] = []
    headers: CopyExemptions = defaultdict(set)
    for coupling in policy.couplings:
        shas = by_action[coupling.action]
        header, problem = _coupling_status(root, coupling, shas, parse_comments)
        line, reason = next(anchors, (1, None))
        path = PIN_POLICY_PATH.as_posix()
        if header is not None:
            headers[coupling.path].add((header.line, header.column))
            line, path = header.line, coupling.path
            if header.suppression is not None:
                reason = header.suppression
        if problem is not None:
            findings.extend(
                PinPolicyFinding(
                    "PP004",
                    path,
                    line,
                    coupling.action,
                    sha,
                    None,
                    reason,
                    coupled_path=coupling.path,
                    message=f"{problem}; re-copy the file from the new pin",
                )
                for sha in sorted(shas) or (None,)
            )
    return findings, headers
