# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Detection of allow-list pins in workflow and action YAML.

An allow-list pin is a ``uses:``-style coordinate naming a file in a
host repository, written as the value of an ordinary workflow input.
Dependabot cannot see those coordinates, so they drift. Finding them is
the first half of the job; this module is that half, and nothing more --
it performs no network, cache or filesystem work beyond reading the file
it was asked to scan.

Detection runs in two stages, as set out in section 5.1 of
``docs/ALLOW_LIST_FEATURE.md``.

**Stage 1, structural identification.** The composed YAML node tree from
:meth:`~gha_workflow_linter.scanner.WorkflowScanner.compose_workflow_file`
is walked, and candidate scalars are collected from nine locations:

1. ``jobs.<job>.steps[*].with.config`` -- the shared resolver's input is
   always named ``config``, but other actions use the name too, so a
   scalar here qualifies only when it also carries a mark of intent:
   an explicit ``@<ref>``, a ``//`` separator, or the workflow org as
   its host org.
2. ``on.workflow_call.inputs.<name>.default``.
3. ``jobs.<job>.with.<name>`` -- a reusable-workflow caller.
4. ``env.<name>`` and ``jobs.<job>.env.<name>`` -- a variable the
   consuming step reads by expression, such as
   ``config: ${{ env.HARDEN_RUNNER_ALLOWLIST }}``.
5. ``runs.steps[*].with.config`` in an action, under the rule for
   location 1.
6. ``inputs.<name>.default`` in an action.
7. ``jobs.<job>.steps[*].env.<name>`` and ``runs.steps[*].env.<name>``.
8. ``jobs.<job>.steps[*].with.<name>`` and ``runs.steps[*].with.<name>``,
   for any name but ``config``.
9. ``on.workflow_dispatch.inputs.<name>.default``.

A document is an action when it has a top-level ``runs`` mapping,
whatever its filename; only then are its top-level ``inputs`` and
``runs.steps`` read.

Every location but 1 and 5 carries an arbitrary key name, so a scalar
found there qualifies only when the recogniser predicate accepts it: it
must parse under the grammar in :mod:`gha_workflow_linter.allow_list_spec`
*and* either name the conventional allow-list filename explicitly or sit
under a key whose name matches :data:`DEFAULT_KEY_PATTERNS`. A key name
alone is not enough: flags and paths share those names, and a bare word
such as ``false`` parses as an org, so a scalar recognised by its key
must also carry the mark of intent locations 1 and 5 require.

**Stage 2, lexical extraction.** Comments are lexical and do not survive
composition, so each candidate's source line is read back and the
version comment, quoting style and suppression directives are recovered
from it. Every pin therefore carries an exact anchor -- 1-based line,
0-based column -- that a later fixer can rewrite without re-parsing.

A floating ref can be deliberate. Where a reference key appears in
:data:`UNPINNED_FLAG_PAIRS`, the scanner also reads the paired flag from
the same mapping and records on the pin, as
:attr:`AllowListPin.unpinned_opt_in`, whether that flag opts in. It
never widens what is collected; it only annotates what already was.

There is deliberately **no per-consumer registry** (section 5.4). Every
allow-list consumer shares one grammar, one resolver and one host
repository, and staleness never depends on the consumer family, so
detection keys on syntax alone. A new consumer is covered on the day it
appears, with no code change here.

The two-position comment problem (section 2) is handled throughout: the
version comment may be a YAML comment *outside* the quotes, which PyYAML
discards, or an in-scalar comment *inside* them, which the action's own
``split_comment`` strips. Both are recognised, the in-scalar form takes
precedence when both are present, and :attr:`AllowListPin.comment_position`
records which form was found so a rewrite can preserve it.

Note:
    A scalar that fails to parse under the grammar is skipped with a
    debug log wherever it is found, and so is a step ``config``, or a
    scalar recognised by its key name alone, that parses but carries no
    mark of intent. Section 5.4 is explicit that
    the failure mode for an unrelated ``config:`` value must be a skip
    rather than a false finding: a relative path such as
    ``config-sample/patterns.yaml`` is a valid coordinate naming a host
    repository that does not exist. :class:`AllowListPin` has no
    representation for a spec that did not resolve. Reporting a
    genuinely broken coordinate as ``INVALID_SPEC`` (section 7.2)
    belongs to the orchestrator, which knows which action consumes the
    input.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from enum import Enum
import fnmatch
import logging
from typing import TYPE_CHECKING

import yaml

from .allow_list_spec import (
    DEFAULT_FILENAME,
    SpecError,
    parse_spec,
    resolve_spec,
    split_comment,
)
from .directives import Directive, find_suppression, parse_trailing_comment
from .scanner import WorkflowScanner
from .shell import _yaml

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator, Mapping, Sequence
    from pathlib import Path

    from .allow_list_spec import ResolvedSpec
    from .directives import Suppression, SuppressionSource
    from .models import Config

__all__ = [
    "DEFAULT_KEY_PATTERNS",
    "UNPINNED_FLAG_PAIRS",
    "AllowListPin",
    "AllowListScanner",
    "CommentPosition",
    "QuoteStyle",
    "UnpinnedOptIn",
]

#: Key-name patterns recognised as allow-list coordinates where the key
#: name is arbitrary (every location but 1 and 5). Matched with
#: :mod:`fnmatch`, case-insensitively. ``allow_list`` and ``allowlist``
#: are distinct spellings under glob matching, so both are listed. A
#: match alone does not make a pin: the value must also carry a mark of
#: intent, since flags such as ``allow_list_summary`` share the names.
DEFAULT_KEY_PATTERNS: tuple[str, ...] = (
    "*allow_list*",
    "*allowlist*",
    "*allow-list*",
)

#: Reference keys whose consumer accepts a deliberately floating ref,
#: mapped to the flag that opts in to it. The flag must sit in the same
#: mapping as the reference: the same ``with:`` block, or for an input,
#: the paired input's ``default``. This is an explicit table rather than
#: a pattern, so an unrelated key can never switch pinning off by
#: accident.
UNPINNED_FLAG_PAIRS: dict[str, str] = {
    "harden_runner_supplemental_allowlist": (
        "harden_runner_supplemental_unpinned"
    ),
    "supplemental_config": "supplemental_unpinned",
}

#: Marker introducing a GitHub expression. A value holding one is
#: resolved at run time and is not a pin.
_EXPRESSION_MARKER = "${{"

#: Workflow triggers whose inputs carry a default (locations 2 and 9).
_INPUT_TRIGGERS = ("workflow_call", "workflow_dispatch")


class QuoteStyle(str, Enum):
    """How a scalar is quoted in the source."""

    NONE = "none"
    SINGLE = "single"
    DOUBLE = "double"


class CommentPosition(str, Enum):
    """Which of the two comment positions carried the version.

    Attributes:
        NONE: The pin has no trailing comment in either position.
        YAML: A YAML comment, with the ``#`` outside the quotes. PyYAML
            discards it, and the action never sees it. Every pin in the
            current estate uses this form.
        IN_SCALAR: A comment inside the quotes, part of the scalar,
            stripped by the action's own ``split_comment``.
    """

    NONE = "none"
    YAML = "yaml"
    IN_SCALAR = "in_scalar"


class UnpinnedOptIn(str, Enum):
    """How a pin's paired flag declares a floating ref deliberate.

    Attributes:
        NONE: No paired flag, or one that is not ``true``. A floating
            ref is reported and pinned as usual.
        LITERAL: The flag is literally ``true``, so a floating ref is
            intended and produces no finding.
        EXPRESSION: The flag is a GitHub expression, so the caller
            decides at run time. A floating ref is reported but never
            rewritten.
        MIXED: YAML aliases share the scalar between uses whose flags
            disagree. A floating ref is reported, since not every use
            opts in, but never rewritten, since the shared scalar would
            pin a use that does.
    """

    NONE = "none"
    LITERAL = "literal"
    EXPRESSION = "expression"
    MIXED = "mixed"


@dataclass(frozen=True)
class AllowListPolicyUse:
    """PP005 metadata for one consumer of an allow-list scalar."""

    suppression: str | None
    alias_version: tuple[int, str] | None = None  # 1-based line and version


@dataclass(frozen=True)
class AllowListPin:
    """A detected allow-list coordinate in a workflow file.

    Attributes:
        file_path: File the pin was found in.
        line_number: 1-based line of the scalar's first character.
        column: 0-based column of the scalar's first character. For a
            quoted scalar this is the opening quote, not the first
            character of the value.
        key_path: Document path to the scalar, with sequence indices
            rendered as decimal strings, for example
            ``("jobs", "build", "steps", "0", "with", "config")``.
        raw_line: The source line, without its line ending.
        raw_value: The scalar as written, with any in-scalar comment
            removed and surrounding whitespace left intact.
        quote_style: Quoting inferred from the source text at ``column``.
        version_comment: Version token of the effective trailing comment,
            or ``None`` when there is no comment or it carries only
            directives.
        comment_position: Which position the effective comment came from.
        directives: Suppression directives in force for this pin. Empty
            when none apply.
        suppressed_by: Where the suppression was authored, or ``None``
            when the pin is not suppressed.
        suppression_reason: Free text the suppression carried, if any.
        spec: The coordinate resolved into lookup components.
        auto_fixable: ``False`` for a scalar spanning several lines,
            which is recorded and reported but never rewritten.
        unpinned_opt_in: What the paired flag in
            :data:`UNPINNED_FLAG_PAIRS` says about a floating ref.
        end_column: End of the scalar, exclusive, if it is single-line.
        ref_location: Line and column of the literal ref, even inside
            a multi-line scalar, or ``None`` if not located.
        outer_comment: YAML comment after the scalar or its block indicator.
        outer_comment_line: 1-based line of the outer comment, even when
            absent, or ``None`` when there is no supported comment site.
        line_ends_in_scalar: Whether a scalar continues past the pin's line.
        policy_uses: Consumer-specific YAML comments for pin policy.
    """

    file_path: Path
    line_number: int
    column: int
    key_path: tuple[str, ...]
    raw_line: str
    raw_value: str
    quote_style: QuoteStyle
    version_comment: str | None
    comment_position: CommentPosition
    directives: frozenset[Directive]
    suppressed_by: SuppressionSource | None
    suppression_reason: str | None
    spec: ResolvedSpec
    auto_fixable: bool
    unpinned_opt_in: UnpinnedOptIn = UnpinnedOptIn.NONE
    end_column: int | None = None
    ref_location: tuple[int, int] | None = None
    outer_comment: str | None = None
    outer_comment_line: int | None = None
    line_ends_in_scalar: bool = False
    policy_uses: tuple[AllowListPolicyUse, ...] = ()


@dataclass(frozen=True)
class _Candidate:
    """A scalar the structural walk offered for recognition.

    Attributes:
        node: The scalar node, carrying the source marks.
        mapping_key: Key node holding the scalar, including its source marks.
        key_path: Document path to the scalar.
        key_name: Name of the mapping key holding the scalar.
        anchored: True when the location names the input (``with.config``
            on a step). The recogniser predicate for arbitrary key names
            does not apply; the scalar needs a mark of intent instead,
            as :func:`_marks_intent` decides. A scalar that is not
            anchored and is recognised by its key name alone needs one
            too.
        unpinned_opt_in: What the paired flag, if any, declares.
    """

    node: yaml.nodes.ScalarNode
    mapping_key: yaml.nodes.ScalarNode
    key_path: tuple[str, ...]
    key_name: str
    anchored: bool
    unpinned_opt_in: UnpinnedOptIn = UnpinnedOptIn.NONE


@dataclass(frozen=True)
class _Lexical:
    """Facts recovered from the source line rather than the node tree.

    Attributes:
        raw_line: The source line, without its line ending.
        quote_style: Quoting inferred at the scalar's start column.
        auto_fixable: False when the scalar spans several lines.
        comments: The trailing comments found, most authoritative first.
            Empty when the pin carries no comment at all.
        position: Which position the first comment came from.
        outer_comment: YAML comment used by PP005.
        outer_comment_line: 1-based line where that comment belongs.
    """

    raw_line: str
    quote_style: QuoteStyle
    auto_fixable: bool
    comments: tuple[str, ...]
    position: CommentPosition
    outer_comment: str | None
    outer_comment_line: int | None


def _key_text(node: yaml.nodes.ScalarNode) -> str:
    """Return a key node's raw text.

    Args:
        node: A scalar key node.

    Returns:
        The key exactly as written in the source. This is deliberately
        the raw text rather than a constructed value: under YAML 1.1 a
        bare ``on:`` key resolves to the boolean ``True``, but the
        composed node still holds ``"on"``.
    """
    return str(node.value)


def _mapping_pairs(
    node: yaml.nodes.Node | None,
) -> list[tuple[yaml.nodes.ScalarNode, yaml.nodes.Node]]:
    """Return a node's ``(key, value)`` pairs when it is a mapping.

    Args:
        node: Any node, or ``None``.

    Returns:
        The mapping's pairs in document order, restricted to those with
        a scalar key. An empty list for any other node, so a caller can
        walk a malformed or unexpected document without guarding every
        step.
    """
    if not isinstance(node, yaml.nodes.MappingNode):
        return []
    pairs: list[tuple[yaml.nodes.ScalarNode, yaml.nodes.Node]] = []
    for key_node, value_node in node.value:
        if isinstance(key_node, yaml.nodes.ScalarNode):
            pairs.append((key_node, value_node))
    return pairs


def _child_pair(
    node: yaml.nodes.Node | None, key: str
) -> tuple[yaml.nodes.ScalarNode, yaml.nodes.Node] | None:
    for key_node, value_node in _mapping_pairs(node):
        if _key_text(key_node) == key:
            return key_node, value_node
    return None


def _child(node: yaml.nodes.Node | None, key: str) -> yaml.nodes.Node | None:
    """Return the value node of ``key`` within a mapping node, if present."""
    pair = _child_pair(node, key)
    return pair[1] if pair is not None else None


def _flag_opt_in(node: yaml.nodes.Node | None) -> UnpinnedOptIn:
    """Classify the value of a paired unpinned flag.

    Args:
        node: The flag's value node, or ``None`` when it is absent.

    Returns:
        :attr:`UnpinnedOptIn.LITERAL` for ``true`` in any case, quoted
        or not; :attr:`UnpinnedOptIn.EXPRESSION` for a GitHub
        expression; :attr:`UnpinnedOptIn.NONE` for anything else.
    """
    if not isinstance(node, yaml.nodes.ScalarNode):
        return UnpinnedOptIn.NONE
    text = str(node.value).strip()
    if _EXPRESSION_MARKER in text:
        return UnpinnedOptIn.EXPRESSION
    if text.lower() == "true":
        return UnpinnedOptIn.LITERAL
    return UnpinnedOptIn.NONE


def _merge_opt_ins(opt_ins: Sequence[UnpinnedOptIn]) -> UnpinnedOptIn:
    """Combine the opt-ins of every use of one shared scalar.

    Args:
        opt_ins: The opt-in of each recognised use, at least one.

    Returns:
        The common opt-in when every use agrees, otherwise
        :attr:`UnpinnedOptIn.MIXED`.
    """
    distinct = set(opt_ins)
    if len(distinct) == 1:
        return distinct.pop()
    return UnpinnedOptIn.MIXED


def _is_trigger_key(node: yaml.nodes.ScalarNode) -> bool:
    """Report whether a top-level key is the workflow trigger block.

    Under YAML 1.1, which ``SafeLoader`` implements, ``on`` is a boolean
    spelling: a document constructed with ``yaml.safe_load`` has the key
    ``True``, not ``"on"``. Walking the *composed* tree sidesteps that,
    because the key node keeps its raw text and only its tag changes.
    Matching on the raw text is therefore both correct and immune to the
    retagging; the tag is deliberately not consulted.

    Args:
        node: A top-level key node.

    Returns:
        True when the key is ``on`` in any capitalisation.
    """
    return _key_text(node).lower() == "on"


def _paired_flag(
    mapping: yaml.nodes.Node | None, name: str, *, in_default: bool
) -> UnpinnedOptIn:
    """Classify the flag paired with ``name`` in the same mapping.

    Args:
        mapping: The mapping holding the reference: a ``with`` block,
            or an ``inputs`` block whose entries carry a ``default``.
        name: The reference's key.
        in_default: True when the flag is the paired input's
            ``default`` rather than a value of ``mapping`` itself.

    Returns:
        What the paired flag declares, or :attr:`UnpinnedOptIn.NONE`
        when ``name`` has no entry in :data:`UNPINNED_FLAG_PAIRS`.
    """
    flag = UNPINNED_FLAG_PAIRS.get(name)
    if flag is None:
        return UnpinnedOptIn.NONE
    node = _child(mapping, flag)
    return _flag_opt_in(_child(node, "default") if in_default else node)


def _collect_with(
    with_node: yaml.nodes.Node | None,
    prefix: tuple[str, ...],
    *,
    step: bool,
) -> Iterator[_Candidate]:
    """Yield the inputs of a ``with`` block (locations 1, 3, 5 and 8).

    Args:
        with_node: The ``with`` node, or ``None``.
        prefix: Key path of the job or step holding ``with``.
        step: True for a step's ``with``, whose ``config`` is anchored
            (locations 1 and 5); False for a reusable-workflow caller's.

    Yields:
        One candidate per scalar input. Recognition happens later.
    """
    for key_node, value_node in _mapping_pairs(with_node):
        if isinstance(value_node, yaml.nodes.ScalarNode):
            name = _key_text(key_node)
            yield _Candidate(
                node=value_node,
                mapping_key=key_node,
                key_path=(*prefix, "with", name),
                key_name=name,
                anchored=step and name == "config",
                unpinned_opt_in=_paired_flag(with_node, name, in_default=False),
            )


def _collect_env(
    env_node: yaml.nodes.Node | None, prefix: tuple[str, ...]
) -> Iterator[_Candidate]:
    """Yield the variables of an ``env`` block (locations 4 and 7).

    Args:
        env_node: The ``env`` node, or ``None``. An ``env`` written as
            an expression or any other non-mapping yields nothing.
        prefix: Key path of the block holding ``env``: empty at the
            workflow level, ``("jobs", <job>)`` for a job, and the
            step's own path for a step.

    Yields:
        One candidate per scalar variable. Recognition happens later.
    """
    for key_node, value_node in _mapping_pairs(env_node):
        if isinstance(value_node, yaml.nodes.ScalarNode):
            name = _key_text(key_node)
            yield _Candidate(
                node=value_node,
                mapping_key=key_node,
                key_path=(*prefix, "env", name),
                key_name=name,
                anchored=False,
            )


def _collect_steps(
    steps_node: yaml.nodes.Node | None, prefix: tuple[str, ...]
) -> Iterator[_Candidate]:
    """Yield the ``with`` and ``env`` scalars of each step.

    Args:
        steps_node: A ``steps`` node, or ``None``.
        prefix: Key path of the block holding ``steps``:
            ``("jobs", <job>)`` in a workflow, ``("runs",)`` in an
            action.

    Yields:
        Candidates from locations 1, 5, 7 and 8, step by step, in the
        order each step writes its ``with`` and ``env`` keys.
    """
    if not isinstance(steps_node, yaml.nodes.SequenceNode):
        return
    for index, step in enumerate(steps_node.value):
        step_path = (*prefix, "steps", str(index))
        for key_node, value_node in _mapping_pairs(step):
            name = _key_text(key_node)
            if name == "with":
                yield from _collect_with(value_node, step_path, step=True)
            elif name == "env":
                yield from _collect_env(value_node, step_path)


def _collect_jobs(jobs_node: yaml.nodes.Node | None) -> Iterator[_Candidate]:
    """Yield every candidate beneath the ``jobs`` block.

    Args:
        jobs_node: The document's ``jobs`` node, or ``None``.

    Yields:
        Candidates from locations 1, 3, 4, 7 and 8, job by job, in the
        order each job writes its ``steps``, ``with`` and ``env`` keys.
    """
    for key_node, job_node in _mapping_pairs(jobs_node):
        job = _key_text(key_node)
        for child_key, child_node in _mapping_pairs(job_node):
            name = _key_text(child_key)
            if name == "steps":
                yield from _collect_steps(child_node, ("jobs", job))
            elif name == "with":
                yield from _collect_with(child_node, ("jobs", job), step=False)
            elif name == "env":
                yield from _collect_env(child_node, ("jobs", job))


def _collect_input_defaults(
    inputs_node: yaml.nodes.Node | None, prefix: tuple[str, ...]
) -> Iterator[_Candidate]:
    """Yield input defaults (locations 2, 6 and 9).

    Args:
        inputs_node: An ``inputs`` node, or ``None``.
        prefix: Key path of the block holding ``inputs``: empty in an
            action, the trigger's path in a workflow.

    Yields:
        One candidate per input carrying a scalar default.
    """
    for key_node, input_node in _mapping_pairs(inputs_node):
        pair = _child_pair(input_node, "default")
        if pair is None:
            continue
        default_key, default = pair
        if isinstance(default, yaml.nodes.ScalarNode):
            name = _key_text(key_node)
            yield _Candidate(
                node=default,
                mapping_key=default_key,
                key_path=(*prefix, "inputs", name, "default"),
                key_name=name,
                anchored=False,
                unpinned_opt_in=_paired_flag(
                    inputs_node, name, in_default=True
                ),
            )


def _collect_trigger_inputs(
    on_node: yaml.nodes.Node | None, on_key: str
) -> Iterator[_Candidate]:
    """Yield the input defaults of every trigger that takes inputs.

    Args:
        on_node: The trigger block's value node, or ``None``. A trigger
            block written as a scalar or a sequence yields nothing.
        on_key: The trigger key exactly as written, for the key path.

    Yields:
        Candidates from locations 2 and 9, in the order the triggers
        are written.
    """
    for key_node, trigger_node in _mapping_pairs(on_node):
        trigger = _key_text(key_node)
        if trigger in _INPUT_TRIGGERS:
            yield from _collect_input_defaults(
                _child(trigger_node, "inputs"), (on_key, trigger)
            )


def _collect_candidates(root: yaml.nodes.Node) -> list[_Candidate]:
    """Walk a composed document for every detection location.

    A document with a top-level ``runs`` mapping is an action, whatever
    its filename, and only then are its top-level ``inputs`` and
    ``runs.steps`` read.

    Args:
        root: Root node of the composed tree.

    Returns:
        Every candidate scalar, in document order.
    """
    runs = _child(root, "runs")
    is_action = isinstance(runs, yaml.nodes.MappingNode)
    candidates: list[_Candidate] = []
    for key_node, value_node in _mapping_pairs(root):
        key = _key_text(key_node)
        if _is_trigger_key(key_node):
            candidates.extend(_collect_trigger_inputs(value_node, key))
        elif key == "jobs":
            candidates.extend(_collect_jobs(value_node))
        elif key == "env":
            candidates.extend(_collect_env(value_node, ()))
        elif is_action and key == "inputs":
            candidates.extend(_collect_input_defaults(value_node, ()))
        elif is_action and key == "runs":
            candidates.extend(_collect_steps(_child(runs, "steps"), ("runs",)))
    return candidates


def _quote_style(raw_line: str, column: int) -> QuoteStyle:
    """Infer a scalar's quoting from the source text.

    Args:
        raw_line: The source line holding the scalar.
        column: 0-based column the scalar starts at.

    Returns:
        The quoting style. A block scalar, whose start mark points at
        its ``|`` or ``>`` indicator, reports :attr:`QuoteStyle.NONE`.
    """
    if column < 0 or column >= len(raw_line):
        return QuoteStyle.NONE
    character = raw_line[column]
    if character == "'":
        return QuoteStyle.SINGLE
    if character == '"':
        return QuoteStyle.DOUBLE
    return QuoteStyle.NONE


def _yaml_comment(raw_line: str, end_column: int) -> str | None:
    """Recover a YAML comment written after a scalar on its own line.

    The same rule the action applies inside the scalar is applied here:
    the ``#`` must be preceded by at least one space or tab, so a ``#``
    abutting the value does not start a comment.

    Args:
        raw_line: The source line holding the scalar.
        end_column: 0-based column just past the scalar's last
            character, which for a quoted scalar is just past its
            closing quote.

    Returns:
        The comment text without its marker, or ``None`` when the line
        carries no comment after the scalar.
    """
    _, comment = split_comment(raw_line[end_column:])
    return comment or None


def _preceding_comment_line(
    lines: Sequence[str],
    index: int,
    *,
    spans: Iterable[_yaml.Span] | None = None,
) -> str | None:
    """Return the immediately preceding line when it is a comment.

    A preceding-line directive binds to exactly one pin, so a blank line
    or any content between the two breaks the binding.

    Args:
        lines: The file's lines, without line endings.
        index: 0-based index of the pinned line.
        spans: Scalar bounds on the preceding line. Omit for legacy
            lexical detection.

    Returns:
        The preceding line, or ``None`` when there is none or it is not
        a comment.
    """
    if index <= 0 or index > len(lines):
        return None
    previous = lines[index - 1]
    if not previous.lstrip().startswith("#"):
        return None
    if spans is not None:
        column = _yaml.comment_column(previous, spans)
        if column is None or previous[:column].strip():
            return None
    return previous


def _policy_comment(
    lines: Sequence[str],
    spans: Mapping[int, Sequence[_yaml.Span]],
    line: int,
    min_column: int = 0,
) -> str | None:
    text = lines[line]
    column = _yaml.comment_column(text, spans.get(line, ()))
    return (
        text[column:] if column is not None and column >= min_column else None
    )


def _policy_use(
    candidate: _Candidate,
    pin: AllowListPin,
    lines: Sequence[str],
    spans: Mapping[int, Sequence[_yaml.Span]],
    alias_line: int | None,
) -> AllowListPolicyUse:
    start, end = (
        candidate.mapping_key.start_mark,
        candidate.mapping_key.end_mark,
    )
    value = candidate.node.start_mark
    if alias_line is not None:
        outer, value_line = (
            _policy_comment(lines, spans, alias_line),
            alias_line,
        )
    elif value.index >= end.index:
        outer, value_line = pin.outer_comment, value.line
    else:
        outer, value_line = None, start.line
    comments = (
        (outer, value_line),
        (_policy_comment(lines, spans, end.line, end.column), start.line),
    )
    reason = None
    for inline, line in comments:
        above = _preceding_comment_line(
            lines, line, spans=spans.get(line - 1, ())
        )
        found = find_suppression(comment=inline, preceding_line=above)
        if found is not None and Directive.PIN_POLICY_OK in found.directives:
            reason = reason or found.reason or ""
    if (
        alias_line is not None
        and alias_line + 1 != pin.outer_comment_line
        and pin.comment_position is not CommentPosition.IN_SCALAR
        and (version := parse_trailing_comment(outer).version) is not None
    ):
        return AllowListPolicyUse(reason, (alias_line + 1, version))
    return AllowListPolicyUse(reason)


def _matches_key_pattern(name: str, patterns: Sequence[str]) -> bool:
    """Report whether a key name matches any configured pattern.

    Args:
        name: The mapping key holding the scalar.
        patterns: fnmatch patterns.

    Returns:
        True when any pattern matches, compared case-insensitively.
        :func:`fnmatch.fnmatchcase` is used over both lowered operands
        so the verdict does not vary with the host filesystem.
    """
    lowered = name.lower()
    return any(
        fnmatch.fnmatchcase(lowered, pattern.lower()) for pattern in patterns
    )


def _names_conventional_filename(spec: ResolvedSpec, filename: str) -> bool:
    """Report whether the author *wrote* the conventional filename.

    The test is deliberately made against the source subpath rather than
    against the resolved
    :attr:`~gha_workflow_linter.allow_list_spec.ResolvedSpec.candidates`.
    An omitted filename defaults to the conventional one, so every
    resolved candidate chain ends in it and testing the chain would
    accept any string that happens to parse. Requiring the author to
    have named the file keeps the predicate conservative, which is the
    stated intent of section 5.1.

    Args:
        spec: The resolved coordinate.
        filename: The conventional allow-list filename.

    Returns:
        True when the coordinate carries a subpath whose last segment is
        ``filename``.
    """
    subpath = spec.source.subpath
    if not spec.source.has_subpath or not subpath:
        return False
    return subpath.rsplit("/", 1)[-1] == filename


def _marks_intent(spec: ResolvedSpec, workflow_org: str) -> bool:
    """Report whether a value was written as a coordinate.

    Applies to a step ``config`` and to a value recognised by its key
    name alone. Other actions take an input named ``config`` too, flags
    such as ``allow_list_summary`` share the allow-list key names, and a
    relative path or a bare word can parse under the grammar. Every
    pinned coordinate in those positions carries one of the marks tested
    here, so a value with none is taken to be something else. The cost
    is a bare coordinate hosted in another org, which syntax cannot tell
    from an unrelated value; it needs an explicit ref or a ``//``.

    Args:
        spec: The resolved coordinate.
        workflow_org: Org owning the workflow being scanned.

    Returns:
        True when the author wrote an ``@<ref>`` or a ``//`` separator,
        or when the host org is ``workflow_org``, compared without
        regard to case and only when ``workflow_org`` is not empty.
    """
    if spec.source.ref or spec.source.has_subpath:
        return True
    return workflow_org != "" and spec.host_org.lower() == workflow_org.lower()


class AllowListScanner:
    """Find allow-list pins, with exact source anchors, in YAML files.

    Attributes:
        config: Linter configuration, supplying the file-reading and
            YAML-composition behaviour shared with the action-call scan.
        workflow_org: Org owning the workflow being scanned.
        key_patterns: Key-name patterns for the recogniser predicate.
        filename: Conventional allow-list filename.
        unresolved_org_refs: Shorthand refs skipped in the last file
            because the workflow org was unknown, as (1-based line, ref) pairs.

    Note:
        ``workflow_org`` is not optional in practice. The shorthand
        ``@<sha>`` form, which every internal workflow uses, has no host
        org of its own and takes it from here; an empty or invalid org
        makes those coordinates unparsable, and they are then skipped
        with a debug log like any other unparsable scalar. Callers
        determine the org as described in section 6.3 of the design.
    """

    def __init__(
        self,
        config: Config,
        workflow_org: str,
        *,
        key_patterns: Sequence[str] | None = None,
        filename: str = DEFAULT_FILENAME,
    ) -> None:
        """Initialise the scanner.

        Args:
            config: Linter configuration.
            workflow_org: Org owning the workflow being scanned. It
                supplies the host org when a coordinate omits it.
            key_patterns: Key-name patterns recognised in every
                location but 1 and 5. Defaults to :data:`DEFAULT_KEY_PATTERNS`.
            filename: Conventional allow-list filename, the other half
                of the recogniser predicate.
        """
        self.config = config
        self.workflow_org = workflow_org
        self.key_patterns = tuple(
            DEFAULT_KEY_PATTERNS if key_patterns is None else key_patterns
        )
        self.filename = filename
        self.unresolved_org_refs: set[tuple[int, str]] = set()
        self.logger = logging.getLogger(__name__)
        self._scanner = WorkflowScanner(config)

    def scan_file(self, file_path: Path) -> list[AllowListPin]:
        """Return every allow-list pin in one workflow or action file.

        Args:
            file_path: Path to the file to scan.

        Returns:
            The pins found, in document order. Empty when the file
            cannot be read, is not valid YAML, is empty, or holds no
            recognised coordinate. Never raises for a bad file.
        """
        self.unresolved_org_refs.clear()
        root = self._scanner.compose_workflow_file(file_path)
        if root is None:
            return []

        try:
            text = file_path.read_text(encoding="utf-8")
            candidates = list(_collect_candidates(root))
            aliases = (
                _yaml.alias_value_lines(text)
                if any(
                    item.node.start_mark.index < item.mapping_key.end_mark.index
                    for item in candidates
                )
                else {}
            )
        except (OSError, UnicodeDecodeError, yaml.YAMLError) as error:
            self.logger.warning(f"Error reading file {file_path}: {error}")
            return []

        lines = _yaml.split_lines(text.removeprefix("\ufeff"))
        pins = self._scan_pins(
            candidates,
            file_path,
            lines,
            _yaml.scalar_spans((root,), lines),
            aliases,
        )
        self.logger.debug(f"Found {len(pins)} allow-list pins in {file_path}")
        return pins

    def _scan_pins(
        self,
        candidates: Sequence[_Candidate],
        file_path: Path,
        lines: Sequence[str],
        spans: Mapping[int, Sequence[_yaml.Span]],
        aliases: Mapping[int, int],
    ) -> list[AllowListPin]:
        # Yield one rewrite target per scalar while retaining the policy
        # comments and opt-in flags of each recognised consumer.
        shared: dict[
            int,
            tuple[AllowListPin, list[UnpinnedOptIn], list[AllowListPolicyUse]],
        ] = {}
        for candidate in candidates:
            marker = id(candidate.node)
            if marker not in shared:
                pin = self._build_pin(candidate, file_path, lines, spans)
                if pin is None:
                    continue
                shared[marker] = (pin, [], [])
            elif self._resolve_candidate(candidate) is None:
                continue
            pin, opt_ins, uses = shared[marker]
            opt_ins.append(candidate.unpinned_opt_in)
            alias_line = aliases.get(candidate.mapping_key.start_mark.index)
            uses.append(_policy_use(candidate, pin, lines, spans, alias_line))

        return [
            replace(
                pin,
                unpinned_opt_in=_merge_opt_ins(opt_ins),
                policy_uses=tuple(uses),
            )
            for pin, opt_ins, uses in shared.values()
        ]

    def scan_files(
        self, paths: Iterable[Path]
    ) -> dict[Path, list[AllowListPin]]:
        """Scan several files, keeping only those that hold pins.

        Args:
            paths: Files to scan.

        Returns:
            Mapping of file path to its pins, in scan order. Files
            without pins are omitted, matching the convention of
            :meth:`~gha_workflow_linter.scanner.WorkflowScanner.scan_directory`.
        """
        results: dict[Path, list[AllowListPin]] = {}
        for path in paths:
            pins = self.scan_file(path)
            if pins:
                results[path] = pins
        return results

    def _resolve_candidate(self, candidate: _Candidate) -> ResolvedSpec | None:
        """Apply the skip rules and the recogniser to one candidate.

        Args:
            candidate: A scalar offered by the structural walk.

        Returns:
            The resolved coordinate, or ``None`` when the scalar is not
            a pin. Every rejection is logged at debug level and none
            produces a finding (design sections 5.2 and 5.4).
        """
        text = str(candidate.node.value)
        key = ".".join(candidate.key_path)

        if _EXPRESSION_MARKER in text:
            self.logger.debug(
                f"Skipping {key}: value is a GitHub expression, not a pin"
            )
            return None

        try:
            spec = resolve_spec(text, workflow_org=self.workflow_org)
        except SpecError as error:
            if not self.workflow_org:
                self._record_unresolved_org(candidate, text)
            self.logger.debug(f"Skipping {key}: not a config spec ({error})")
            return None

        if candidate.anchored:
            if _marks_intent(spec, self.workflow_org):
                return spec
            reason = (
                "carries no '@<ref>', no '//' and no host org "
                f"'{self.workflow_org}'"
            )
        elif _names_conventional_filename(spec, self.filename):
            return spec
        elif _matches_key_pattern(candidate.key_name, self.key_patterns):
            if _marks_intent(spec, self.workflow_org):
                return spec
            reason = (
                "sits under a recognised key but carries no '@<ref>', "
                f"no '//' and no host org '{self.workflow_org}'"
            )
        else:
            reason = f"names neither '{self.filename}' nor a recognised key"

        self.logger.debug(f"Skipping {key}: parses as a spec but {reason}")
        return None

    def _record_unresolved_org(self, candidate: _Candidate, text: str) -> None:
        """Retain recognised shorthand refs without changing scan results."""
        try:
            parts = parse_spec(split_comment(text.strip())[0])
        except SpecError:
            # The original resolution error is logged by the caller.
            return
        if parts.repospec.strip("/") or not parts.ref:
            return
        if (
            candidate.anchored
            or _matches_key_pattern(candidate.key_name, self.key_patterns)
            or parts.subpath.rsplit("/", 1)[-1] == self.filename
        ):
            self.unresolved_org_refs.add(
                (candidate.node.start_mark.line + 1, parts.ref)
            )

    def _lexical_context(
        self,
        node: yaml.nodes.ScalarNode,
        in_scalar_comment: str,
        lines: Sequence[str],
        spans: Mapping[int, Sequence[_yaml.Span]],
    ) -> _Lexical:
        """Recover the source-level facts around a candidate scalar.

        Args:
            node: The candidate scalar node.
            in_scalar_comment: Comment found inside the scalar, ``""``
                when it has none.
            lines: The file's lines, without line endings.
            spans: Scalar bounds on each source line.

        Returns:
            The quoting, fixability and trailing comments of the pin.
            The in-scalar comment is listed first when present, because
            it is the one the action itself sees; a YAML comment on the
            same line follows it. The outer comment is also retained
            separately for PP005, including on a block indicator or the
            line where a plain or quoted scalar ends.
        """
        start = node.start_mark
        end = node.end_mark
        raw_line = lines[start.line] if start.line < len(lines) else ""
        multiline = start.line != end.line

        yaml_comment = (
            None if multiline else _yaml_comment(raw_line, end.column)
        )
        comments = tuple(
            comment
            for comment in (in_scalar_comment or None, yaml_comment)
            if comment is not None
        )
        if in_scalar_comment:
            position = CommentPosition.IN_SCALAR
        elif yaml_comment is not None:
            position = CommentPosition.YAML
        else:
            position = CommentPosition.NONE

        outer_comment, outer_comment_line = None, None
        line, column = (
            _yaml.scalar_content_start(lines, node)
            if node.style in ("|", ">")
            else (end.line, end.column)
        )
        if line < len(lines):
            outer_comment_line = line + 1
            outer_comment = _policy_comment(lines, spans, line, column)

        return _Lexical(
            raw_line=raw_line,
            quote_style=_quote_style(raw_line, start.column),
            auto_fixable=not multiline,
            comments=comments,
            position=position,
            outer_comment=outer_comment,
            outer_comment_line=outer_comment_line,
        )

    def _find_suppression(
        self, lexical: _Lexical, line_index: int, lines: Sequence[str]
    ) -> Suppression | None:
        """Resolve the suppression in force for one pin.

        Either comment position may carry the inline directive, so each
        is offered in turn, most authoritative first. The preceding-line
        form is checked on every attempt, which is harmless: the first
        call already returns it when no inline directive exists.

        Args:
            lexical: The pin's recovered source facts.
            line_index: 0-based index of the pinned line.
            lines: The file's lines, without line endings.

        Returns:
            The effective suppression, or ``None`` when neither form
            declares a directive.
        """
        preceding = _preceding_comment_line(lines, line_index)
        comments: tuple[str | None, ...] = lexical.comments or (None,)
        for comment in comments:
            suppression = find_suppression(
                comment=comment, preceding_line=preceding
            )
            if suppression is not None:
                return suppression
        return None

    def _build_pin(
        self,
        candidate: _Candidate,
        file_path: Path,
        lines: Sequence[str],
        spans: Mapping[int, Sequence[_yaml.Span]],
    ) -> AllowListPin | None:
        """Turn a recognised candidate into a fully anchored pin.

        Args:
            candidate: A scalar offered by the structural walk.
            file_path: File the scalar was found in.
            lines: The file's lines, without line endings.
            spans: Scalar bounds on each source line.

        Returns:
            The pin, or ``None`` when the candidate is not one.
        """
        spec = self._resolve_candidate(candidate)
        if spec is None:
            return None

        node = candidate.node
        raw_value, in_scalar_comment = split_comment(str(node.value))
        lexical = self._lexical_context(node, in_scalar_comment, lines, spans)
        suppression = self._find_suppression(
            lexical, node.start_mark.line, lines
        )
        effective = lexical.comments[0] if lexical.comments else None
        ref_location = (
            _yaml.scalar_ref_position(lines, node, raw_value.strip())
            if spec.source.ref
            else None
        )

        return AllowListPin(
            file_path=file_path,
            line_number=node.start_mark.line + 1,
            column=node.start_mark.column,
            key_path=candidate.key_path,
            raw_line=lexical.raw_line,
            raw_value=raw_value,
            quote_style=lexical.quote_style,
            version_comment=parse_trailing_comment(effective).version,
            comment_position=lexical.position,
            directives=(
                suppression.directives
                if suppression is not None
                else frozenset()
            ),
            suppressed_by=(
                suppression.source if suppression is not None else None
            ),
            suppression_reason=(
                suppression.reason if suppression is not None else None
            ),
            spec=spec,
            auto_fixable=lexical.auto_fixable,
            unpinned_opt_in=candidate.unpinned_opt_in,
            end_column=node.end_mark.column if lexical.auto_fixable else None,
            ref_location=ref_location,
            outer_comment=lexical.outer_comment,
            outer_comment_line=lexical.outer_comment_line,
            line_ends_in_scalar=_yaml.line_ends_in_scalar(
                spans.get(node.start_mark.line, ())
            ),
        )
