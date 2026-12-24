# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Compare mirror pins and plan byte-preserving changes to their source."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
import re
import stat
from typing import TYPE_CHECKING

from .allow_list_fix import COMMENT_SEPARATOR, DuplicateFixError
from .directives import parse_trailing_comment
from .file_edit import replace_lines
from .models import pin_policy_identity

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from pathlib import Path

    from .pin_policy_rules import PinPolicyFinding

_COMMENT_PREFIX = re.compile(r"[\s#]*")


@dataclass(frozen=True)
class PinSite:
    """Source of a literal SHA with the bounds of its effective comment.

    ``comment_elsewhere`` marks a version read from another line, which
    the fixer cannot rewrite; ``unfixable`` blocks every rewrite.
    """

    line: str
    sha_column: int
    comment_span: tuple[int, int] | None
    line_ends_in_scalar: bool
    outer_comment: str | None = None
    comment_elsewhere: bool = False
    unfixable: str | None = None


def _shared_pin_requirements(
    pairs: list[tuple[PinPolicyFinding, set[tuple[str, str | None]] | None]],
) -> tuple[
    dict[tuple[str, int], set[str | None]],
    dict[tuple[str, tuple[int, int]], set[str | None]],
]:
    # A same-comment alias changes when its literal anchor is rewritten.
    editable = {
        (pin.path, pin.yaml_comment_line, pin.sha_location)
        for pin, _ in pairs
        if pin.site is not None
        and pin.site.unfixable is None
        and not pin.site.comment_elsewhere
        and pin.sha_location is not None
        and not pin.suppressed
    }
    versions: dict[tuple[str, int], set[str | None]] = defaultdict(set)
    shas: dict[tuple[str, tuple[int, int]], set[str | None]] = defaultdict(set)
    for pin, targets in pairs:
        target = (
            next(iter(targets))
            if targets
            and len(targets) == 1
            and not pin.suppressed
            and (pin.site is None or pin.site.unfixable is None)
            else None
        )
        if pin.sha_location is not None:
            shas[pin.path, pin.sha_location].add(
                target[0] if target is not None else pin.sha
            )
        fallback_line = pin.yaml_comment_fallback_line
        if fallback_line is not None:
            versions[pin.path, fallback_line].add(pin.comment)
        if pin.yaml_comment_line is not None:
            key = pin.path, pin.yaml_comment_line
            if fallback_line is not None and pin.comment is not None:
                # Do not let another pin override an inherited version.
                comment = None
            elif target is not None and (*key, pin.sha_location) in editable:
                comment = target[1]
            else:
                comment = pin.comment
            versions[key].add(comment)
    return versions, shas


def mirror_findings(
    mirrors: Iterable[PinPolicyFinding], sources: Iterable[PinPolicyFinding]
) -> Iterator[PinPolicyFinding]:
    """Only a unanimous source pin can supply a replacement."""
    canonical: dict[str, set[tuple[str, str | None]]] = defaultdict(set)
    for source in sources:
        if source.sha is not None:
            canonical[pin_policy_identity(source.action)].update(
                (source.sha, version) for version in source.value_versions
            )
    pairs = [
        (pin, canonical.get(pin_policy_identity(pin.action))) for pin in mirrors
    ]
    versions, shas = _shared_pin_requirements(pairs)

    for pin, targets in pairs:
        if not targets:
            continue
        if len(targets) > 1:
            yield replace(
                pin, rule="PP005", message=_disagreement(pin, targets)
            )
            continue
        ((sha, comment),) = targets
        if (pin.sha, pin.comment) != (sha, comment):
            message = None
            if (
                pin.sha_location is not None
                and pin.sha != sha
                and len(shas[pin.path, pin.sha_location]) > 1
            ):
                message = "unfixable: shared YAML scalar needs different SHAs"
            elif pin.site is None:
                message = (
                    pin.message
                    or "unfixable: pin is not a literal single-line value"
                )
            elif pin.site.unfixable is not None:
                message = f"unfixable: {pin.site.unfixable}"
            elif pin.site.comment_elsewhere and pin.comment != comment:
                message = "unfixable: version comment is on the uses: key line"
            elif (
                pin.site.comment_span is None
                and pin.site.line_ends_in_scalar
                and comment is not None
                and pin.comment != comment
            ):
                message = "unfixable: line ends inside another YAML scalar"
            elif (
                pin.yaml_comment_line is not None
                and pin.comment != comment
                and len(versions[pin.path, pin.yaml_comment_line]) > 1
            ):
                message = (
                    "unfixable: shared YAML comment needs different versions"
                )
            yield replace(
                pin,
                rule="PP005",
                expected_sha=sha,
                expected_comment=comment,
                message=message,
            )


def _disagreement(
    pin: PinPolicyFinding, targets: set[tuple[str, str | None]]
) -> str:
    if len({sha for sha, _ in targets}) == 1:
        reason = "source version comments disagree"
    elif "//" in pin.action:
        reason = "source allow-list SHAs disagree"
    else:
        reason = "PP001 source SHAs disagree"
    return f"unfixable: {reason}"


def _replace_version(
    body: str, current: str | None, expected: str | None
) -> str:
    if parse_trailing_comment(body).version != current:
        raise ValueError("version comment is not literal in the source line")
    offset = _COMMENT_PREFIX.match(body)
    start = offset.end() if offset else 0
    if current is None and expected is not None:
        prefix = body[:start]
        if prefix.endswith("#"):
            prefix += " "
        tail = f" {body[start:]}" if body[start:] else ""
        return prefix + expected + tail
    end = start + len(current or "")
    updated = body[:start] + (expected or "") + body[end:]
    if parse_trailing_comment(updated).version != expected:
        raise ValueError(
            "removing the version would change the remaining comment"
        )
    return updated


def _fixed_line(site: PinSite, pin: PinPolicyFinding, expected_sha: str) -> str:
    line = site.line
    expected = pin.expected_comment
    if pin.comment != expected:
        if site.comment_span is None:
            if expected is None:
                raise ValueError("version comment has no source span")
            line += f"{COMMENT_SEPARATOR}# {expected}"
        else:
            start, end = site.comment_span
            comment = _replace_version(line[start:end], pin.comment, expected)
            if end < len(line):
                _check_scalar_edit(
                    line[end], comment, expected, site.outer_comment
                )
            line = line[:start] + comment + line[end:]
    if pin.sha == expected_sha:
        return line
    start = site.sha_column
    return line[:start] + expected_sha + line[start + len(expected_sha) :]


def _check_scalar_edit(
    quote: str, comment: str, version: str | None, outer_comment: str | None
) -> None:
    if version is not None and (
        quote in version or (quote == '"' and "\\" in version)
    ):
        raise ValueError("version would need escaping inside the scalar")
    # An empty in-scalar comment exposes the outer YAML comment.
    if (
        not comment.strip(" #\t")
        and parse_trailing_comment(outer_comment).version
    ):
        raise ValueError("removing the version would expose an outer version")


@dataclass(frozen=True)
class _Planned:
    finding: PinPolicyFinding
    before: str
    after: str


@dataclass(frozen=True)
class MirrorEdits:
    """Unresolved findings and per-file results of an attempted fix."""

    remaining: list[PinPolicyFinding]
    fixed_files: dict[str, int]
    problems: list[str]


def _plan(
    root: Path, findings: Iterable[PinPolicyFinding]
) -> tuple[dict[str, dict[int, _Planned]], list[PinPolicyFinding]]:
    plans: dict[str, dict[int, _Planned]] = {}
    remaining = []
    for pin in findings:
        site, sha = pin.site, pin.expected_sha
        if (
            pin.rule != "PP005"
            or pin.suppressed
            or pin.message is not None
            or site is None
            or sha is None
        ):
            remaining.append(pin)
            continue
        try:
            after = _fixed_line(site, pin, sha)
        except ValueError as error:
            remaining.append(replace(pin, message=f"unfixable: {error}"))
            continue
        by_line = plans.setdefault(pin.path, {})
        if pin.line in by_line:
            raise DuplicateFixError(
                root / pin.path, pin.line, kind="pin policy"
            )
        by_line[pin.line] = _Planned(pin, site.line, after)
    return plans, remaining


def _write_mirror(path: Path, lines: dict[int, _Planned]) -> int:
    if not stat.S_ISREG(path.lstat().st_mode) or path.resolve() != path:
        raise ValueError("not a regular file inside the repository")
    text = path.read_text(encoding="utf-8-sig")
    if re.search(r"[\x85\u2028\u2029]", text) is not None:
        raise ValueError("YAML line separators do not match the editor's lines")
    actual = text.split("\n")
    for line, plan in lines.items():
        if line > len(actual) or actual[line - 1] != plan.before:
            raise ValueError(f"line {line} changed since scanning")
    return len(
        replace_lines(path, {n: plan.after for n, plan in lines.items()})
    )


def apply_mirror_fixes(
    root: Path, findings: list[PinPolicyFinding]
) -> MirrorEdits:
    """Plan all edits before replacing any file, then apply one file at a time."""
    try:
        plans, remaining = _plan(root, findings)
    except DuplicateFixError as error:
        return MirrorEdits(findings, {}, [str(error)])

    fixed_files: dict[str, int] = {}
    problems = []
    for path, lines in plans.items():
        try:
            fixed_files[path] = _write_mirror(root / path, lines)
        except (OSError, ValueError, RuntimeError) as error:
            problems.append(f"{path}: {error}")
            remaining.extend(plan.finding for plan in lines.values())
    return MirrorEdits(remaining, fixed_files, problems)
