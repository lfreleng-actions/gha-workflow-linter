# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Workflow and action files, read as YAML.

PyYAML gives each ``run:`` value exactly as the runner receives it:
comments dropped, quotes removed, folded blocks joined. Each step's
shell comes with a line map back to the file, its environment from the
scopes that apply to it.

YAML values reach the runner literally: GitHub substitutes ``${{ }}``
expressions in them but never shell-expands ``$name`` or ``~``. They
become words of quoted literal text and expression parts, which the
shell code then reads as the literals they are.
"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import pairwise
import re
from typing import TYPE_CHECKING

import yaml

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Sequence

# The parts of a word the reader produces. ``Lit`` is literal text and
# ``Expr`` a ``${{ }}`` expression; ``Word`` is a sequence of them.
MARK_OPEN = "\ue000"
MARK_CLOSE = "\ue001"


@dataclass
class Lit:
    """Literal text; ``quoted`` when it came from quotes."""

    text: str
    quoted: bool = False


@dataclass
class Expr:
    """A GitHub expression, which reaches the shell as literal text."""

    kind: str
    index: int


Part = Lit | Expr


@dataclass
class Word:
    """One value: its parts, and where it sits in the text."""

    parts: list[Part]
    start: int = 0
    end: int = 0


def find_expressions(text: str) -> list[tuple[int, int, str]]:
    """Each ``${{ }}`` expression: its start, end and body.

    The body may span lines, as in a block scalar, and ends at the
    first ``}}`` outside a single-quoted string (``''`` is a quote).
    Read once, left to right, so a crafted value costs its length; an
    unterminated expression is text.
    """
    found: list[tuple[int, int, str]] = []
    position = 0
    while True:
        start = text.find("${{", position)
        if start < 0:
            return found
        index = start + 3
        quoted = False
        end = -1
        while index < len(text):
            char = text[index]
            if char == "'":
                quoted = not quoted
            elif not quoted and text.startswith("}}", index):
                end = index
                break
            index += 1
        if end < 0:
            return found
        found.append((start, end + 2, text[start + 3 : end].strip()))
        position = end + 2


EXPRESSION_KINDS = {
    "github.action_path": "action_path",
    "github.workspace": "workspace",
    "env.PYTHONPATH": "pythonpath",
    "runner.temp": "temp",
}
# Shells that do not read a step's run: text as POSIX-style shell.
NOT_SHELL = re.compile(r"^(?:python\d*(?:\.\d+t?)?|pwsh|powershell|cmd|node)$")
MARKER = re.compile(
    re.escape(MARK_OPEN) + r"(\w+):(\d+)" + re.escape(MARK_CLOSE)
)
# A comment after a value: YAML needs blank space before its ``#``.
TRAILING_COMMENT = re.compile(r"[ \t]+(#.*)$")
# A scalar's start mark can be on an anchor or tag before its content.
_SCALAR_PROPERTIES = re.compile(r"[ \t]*(?:[&!]\S*(?:[ \t]+|$))*")
# The line breaks PyYAML counts, so line numbers agree with its marks.
LINE_BREAK = re.compile("\r\n|[\r\n\x85\u2028\u2029]")
# Node visits allowed per file. Aliases let a small file name the same
# subtree many times over; real workflows use a few thousand visits.
VISIT_BUDGET = 200_000


@dataclass
class Expression:
    """One ``${{ }}`` expression: what it names, and its original text."""

    kind: str
    name: str
    text: str


@dataclass
class Block:
    """The shell of one ``run:`` step, or of a whole script.

    ``starts`` maps the text back to the file: the offset in the value
    (as written, before its ``${{ }}`` expressions are marked) where
    each source line's text starts, with the line's 1-based number, in
    order. ``comment`` is the YAML comment after a plain or quoted
    value, with its 1-based line: YAML drops it from the value, so the
    shell never sees it. ``job`` is the workflow job holding the step
    (empty in an action) and ``step`` its position among the file's
    steps.
    """

    text: str
    starts: list[tuple[int, int]]
    env: dict[str, Word] = field(default_factory=dict)
    comment: tuple[int, str] | None = None
    job: str = ""
    step: int = 0

    def line_at(self, offset: int) -> int:
        """The 1-based source line of an offset in the value."""
        index = bisect_right(self.starts, offset, key=lambda start: start[0])
        return self.starts[max(index - 1, 0)][1]


def line_starts(text: str, first: int) -> list[tuple[int, int]]:
    """Where each line of a text starts, numbered from ``first``."""
    starts = [(0, first)]
    for number, match in enumerate(re.finditer("\n", text), start=first + 1):
        starts.append((match.end(), number))
    return starts


@dataclass
class SetupUv:
    """One ``astral-sh/setup-uv`` step: its ``uses:`` line and settings.

    ``inputs`` holds its ``with:`` values, by lower-cased name and
    trimmed as setup-uv reads them, and ``env`` its own step ``env:``,
    by name and value as written, each scalar as a word; ``directory``
    is the ``working-directory`` input, or None when it is not set.
    ``step`` is the step's position among the file's steps.
    """

    line: int
    directory: Word | None
    inputs: dict[str, Word] = field(default_factory=dict)
    env: dict[str, Word] = field(default_factory=dict)
    step: int = 0


@dataclass
class Step:
    """One step: its job (empty in an action), position, ``id`` and action.

    ``action`` is the ``uses:`` action without its ref, lower-cased;
    ``block`` the index in ``YamlFile.blocks`` of its POSIX-style
    ``run:`` text, or -1. ``conditional`` is set when an ``if:`` or a
    ``continue-on-error:`` other than ``false`` means the step may
    leave its outputs empty.
    """

    job: str
    step: int
    id: str | None
    action: str
    block: int = -1
    conditional: bool = False


@dataclass
class UvEnv:
    """A uv interpreter setting in a YAML ``env:``: UV_PYTHON and the like.

    ``scope`` is ``step``, ``job`` or ``file``; ``job`` and ``step``
    place it as ``Step`` does, ``step`` being 0 outside a step.
    """

    line: int
    name: str
    value: Word
    scope: str
    job: str = ""
    step: int = 0


# The uv settings that choose an interpreter, matched in any case.
UV_INTERPRETER_SETTINGS = frozenset(
    {"UV_PYTHON", "UV_SYSTEM_PYTHON", "UV_MANAGED_PYTHON"}
)


@dataclass
class YamlFile:
    """What the scan reads from one workflow or action file.

    ``runs`` holds every step's ``run:`` text with the step's position
    among the file's steps, whatever its shell; ``blocks`` only the
    POSIX-style ones. Positions follow the file's order, so one step
    comes before another even when flow style puts both on one line.
    ``steps`` holds every step, ``uv_env`` the uv interpreter settings
    of every ``env:`` scope outside setup-uv steps.
    """

    blocks: list[Block] = field(default_factory=list)
    pythonpath: list[tuple[int, Word]] = field(default_factory=list)
    setup_uv: list[SetupUv] = field(default_factory=list)
    runs: list[tuple[int, str]] = field(default_factory=list)
    expressions: list[Expression] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    uv_env: list[UvEnv] = field(default_factory=list)


def split_lines(text: str) -> list[str]:
    """A YAML file's lines, split where PyYAML counts a new line."""
    return LINE_BREAK.split(text)


def scalar_ref_position(
    lines: Sequence[str], node: yaml.ScalarNode, coordinate: str
) -> tuple[int, int] | None:
    """Find a pin's literal ref, not a copy in a YAML or scalar comment."""
    end = node.end_mark
    offset = coordinate.rindex("@") + 1
    block = node.style in ("|", ">")
    if node.style == '"':
        return _quoted_ref_position(lines, node, coordinate, offset)
    start_line, start_column = scalar_content_start(lines, node)
    if block:
        start_line, start_column = start_line + 1, 0
    for index in range(start_line, min(end.line + 1, len(lines))):
        line = lines[index]
        first = start_column if index == start_line else 0
        last = end.column if index == end.line else len(line)
        if block:
            # The pin starts the content, never a block header or its comment.
            content = line[first:last].lstrip()
            if content.startswith(coordinate):
                return index + 1, last - len(content) + offset
            continue
        column = line.find(coordinate, first, last)
        if column >= 0:
            return index + 1, column + offset
    return None


def _quoted_ref_position(
    lines: Sequence[str], node: yaml.ScalarNode, coordinate: str, offset: int
) -> tuple[int, int] | None:
    start, end = node.start_mark, node.end_mark
    literal = coordinate[offset:]
    fragments: list[str] = []
    for index in range(start.line, min(end.line + 1, len(lines))):
        first = start.column if index == start.line else 0
        last = end.column if index == end.line else len(lines[index])
        text = lines[index][first:last]
        if not fragments:
            quote = text.find('"')
            comment = TRAILING_COMMENT.search(text)
            if (
                quote < 0
                or text.startswith("#")
                or (comment is not None and comment.start() < quote)
            ):
                continue
            first += quote
            text = text[quote:]
        column = -1
        while (column := text.find(literal, column + 1)) >= 0:
            # Check the prefix through the ref. A literal in an in-scalar
            # comment is not the pin, even if the actual ref uses escapes.
            prefix = "\n".join([*fragments, text[: column + len(literal)]])
            if prefix[1:].strip() == coordinate:
                return index + 1, first + column
            try:
                decoded = yaml.safe_load(prefix + '"')
            except yaml.YAMLError:
                # The candidate can end partway through a YAML escape.
                continue
            if isinstance(decoded, str):
                decoded = decoded.strip()
                if decoded == coordinate:
                    return index + 1, first + column
                if not coordinate.startswith(decoded):
                    return None
        fragments.append(text)
    return None


# The columns a scalar covers, open-ended when the end is None.
Span = tuple[int, int | None]


def line_ends_in_scalar(spans: Iterable[Span]) -> bool:
    """Whether a scalar continues past this physical line."""
    return any(end is None for _, end in spans)


def alias_value_lines(text: str) -> dict[int, int]:
    """Map each mapping key's offset to the 0-based line of its alias value.

    Composition resolves aliases to their anchors. The parser still has
    the actual alias mark, even when the value is below its mapping key.
    """
    return {
        key.start_mark.index: value.end_mark.line
        for key, value in pairwise(yaml.parse(text, Loader=yaml.SafeLoader))
        if isinstance(key, yaml.events.ScalarEvent)
        and key.start_mark is not None
        and isinstance(value, yaml.events.AliasEvent)
        and value.end_mark is not None
    }


def scalar_content_start(
    lines: Sequence[str], node: yaml.ScalarNode
) -> tuple[int, int]:
    """Find a scalar's 0-based start, or its ``|`` or ``>`` indicator."""
    start, end = node.start_mark, node.end_mark
    column = start.column
    for line in range(start.line, min(end.line + 1, len(lines))):
        text = lines[line]
        limit = end.column if line == end.line else len(text)
        if properties := _SCALAR_PROPERTIES.match(text, column, limit):
            column = properties.end()
        if column < limit and text[column] != "#":
            return line, column
        column = 0
    return end.line, end.column


def scalar_spans(
    roots: Iterable[yaml.Node], lines: Sequence[str] | None = None
) -> dict[int, list[Span]]:
    """The columns each 0-based line gives to scalar text.

    A ``#`` there is part of a value, not a comment. A block scalar's
    text starts on the line after its indicator, so a comment after the
    indicator stays a comment; its span ends at the start of the line
    after its last line, so the next line is not covered at all. Given
    the file's lines, the span skips anchors and tags before the content
    or block indicator, so comments after those properties stay comments.
    """
    spans: dict[int, list[Span]] = defaultdict(list)
    pending = list(roots)
    seen: set[int] = set()
    while pending:
        node = pending.pop()
        if id(node) in seen:  # an alias repeats its anchor's node
            continue
        seen.add(id(node))
        if isinstance(node, yaml.MappingNode):
            pending.extend(part for pair in node.value for part in pair)
        elif isinstance(node, yaml.SequenceNode):
            pending.extend(node.value)
        elif isinstance(node, yaml.ScalarNode):
            first, start = (
                int(node.start_mark.line),
                int(node.start_mark.column),
            )
            last, end = int(node.end_mark.line), int(node.end_mark.column)
            if lines is not None:
                first, start = scalar_content_start(lines, node)
            if node.style in ("|", ">"):
                first, start = first + 1, 0
            if first > last:
                continue
            if first == last:
                spans[first].append((start, end))
                continue
            spans[first].append((start, None))
            for line in range(first + 1, last):
                spans[line].append((0, None))
            spans[last].append((0, end))
    return spans


def comment_column(line: str, spans: Iterable[Span]) -> int | None:
    """The column a YAML comment opens on a line, if one does.

    A ``#`` opens one at the start of a line or after blank space,
    outside any scalar's text. The spans are sorted once and swept in
    step with the ``#`` columns, so a line of many quoted values costs
    no more than sorting them.
    """
    ordered = sorted(spans, key=lambda span: span[0])
    position = 0
    reach = -1  # the furthest end of a span opened so far
    for index, char in enumerate(line):
        if char != "#" or (index and line[index - 1] not in " \t"):
            continue
        while position < len(ordered) and ordered[position][0] <= index:
            end = ordered[position][1]
            reach = max(reach, len(line) if end is None else end)
            position += 1
        if index >= reach:
            return index
    return None


def comment_columns(
    lines: Iterable[str], roots: Iterable[yaml.Node]
) -> Iterator[tuple[int, int]]:
    """Yield 0-based line and column pairs for genuine YAML comments."""
    spans = scalar_spans(roots)
    for index, line in enumerate(lines):
        column = comment_column(line, spans.get(index, ()))
        if column is not None:
            yield index, column


# The private-use characters the scan uses as markers, here and in
# ``_invocation``. Authored text may hold them; it is scrubbed first.
PRIVATE_USE = re.compile("[\ue000-\ue00f]")


def scrub(text: str) -> str:
    """Replace the scan's marker characters in authored text.

    U+FFFD keeps each one a single character, so offsets and byte
    lengths stay as they were, and no text a file holds can be taken
    for a marker.
    """
    return PRIVATE_USE.sub("\ufffd", text)


def mark_expressions(text: str, table: list[Expression]) -> str:
    """Swap each ``${{ }}`` expression for a marker indexing ``table``.

    Marker characters already in the text are scrubbed first.
    """
    text = scrub(text)

    pieces: list[str] = []
    position = 0
    for start, end, inner in find_expressions(text):
        compact = re.sub(r"\s+", "", inner)
        if not compact.startswith("env."):
            compact = compact.lower()
        kind = EXPRESSION_KINDS.get(compact, "other")
        name = re.sub(r"\W+", "_", inner).strip("_").lower()
        table.append(Expression(kind, name, text[start:end]))
        pieces += [
            text[position:start],
            f"{MARK_OPEN}{kind}:{len(table) - 1}{MARK_CLOSE}",
        ]
        position = end
    pieces.append(text[position:])
    return "".join(pieces)


def restore_expressions(text: str, table: list[Expression]) -> str:
    """Put the original ``${{ }}`` text back in place of each marker."""

    def swap(match: re.Match[str]) -> str:
        index = int(match.group(2))
        return table[index].text if index < len(table) else match.group(0)

    return MARKER.sub(swap, text)


def literal_word(text: str, table: list[Expression]) -> Word:
    """A YAML value as a word: quoted literal text and expressions."""
    marked = mark_expressions(text, table)
    parts: list[Part] = []
    position = 0
    for match in MARKER.finditer(marked):
        if match.start() > position:
            parts.append(Lit(marked[position : match.start()], quoted=True))
        parts.append(Expr(match.group(1), int(match.group(2))))
        position = match.end()
    if position < len(marked) or not parts:
        parts.append(Lit(marked[position:], quoted=True))
    return Word(parts)


def read(text: str, kind: str) -> YamlFile:
    """Read a workflow or action file. Raises ValueError if it is not YAML.

    PyYAML composes nodes recursively, so a file nested deeper than the
    interpreter's recursion limit is refused with ValueError too.
    """
    try:
        documents = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError as error:
        problem = str(error).splitlines()[0] if str(error) else "invalid"
        raise ValueError(f"not valid YAML: {problem}") from error
    except RecursionError as error:
        raise ValueError("not valid YAML: nested too deeply") from error
    found = YamlFile()
    reader = _Reader(split_lines(text), kind, found)
    for document in documents:
        reader.visit(document, [], ())
    return found


def is_step_path(path: tuple[str, ...]) -> bool:
    """Whether ``path`` is a step the runner executes.

    A step is an entry of ``jobs.<id>.steps`` in a workflow, of
    ``runs.steps`` in an action, or of a list at the top of a snippet;
    a ``steps`` list in matrix data or an input is not one.
    """
    return path in (("[]",), ("runs", "steps", "[]")) or (
        len(path) == 4 and path[0] == "jobs" and path[2:] == ("steps", "[]")
    )


def scalar(node: yaml.Node | None) -> str | None:
    """A scalar node's value, or None for anything else."""
    if isinstance(node, yaml.ScalarNode):
        return str(node.value)
    return None


def child(node: yaml.Node | None, key: str) -> yaml.Node | None:
    """The value under ``key`` in a mapping node, if there is one."""
    if not isinstance(node, yaml.MappingNode):
        return None
    found = None
    for name, value in node.value:
        if scalar(name) == key:
            found = value
    return found


# What JavaScript's String.prototype.trim() strips: ECMAScript white
# space (Unicode Zs, tab, vertical tab, form feed, BOM) and line
# terminators. core.getInput() trims every action input with it.
JS_WHITESPACE = (
    "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005"
    "\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"
)


def scalar_words(
    node: yaml.Node | None, table: list[Expression], *, inputs: bool = False
) -> dict[str, Word]:
    """A mapping's scalar values as words, by key; later keys win.

    ``inputs`` reads the mapping as action inputs, the way
    ``core.getInput()`` does: it lower-cases the keys, which reach the
    action as upper-cased ``INPUT_*`` variables whatever their case,
    and trims each value as JavaScript's ``trim()`` does.
    """
    words: dict[str, Word] = {}
    if isinstance(node, yaml.MappingNode):
        for name, value in node.value:
            key, text = scalar(name), scalar(value)
            if key is None or text is None:
                continue
            if inputs:
                key, text = key.lower(), text.strip(JS_WHITESPACE)
            words[key] = literal_word(text, table)
    return words


def key_line(node: yaml.MappingNode, key: str) -> int:
    """The 1-based line of ``key`` in a mapping node."""
    for name, _value in node.value:
        if scalar(name) == key:
            return int(name.start_mark.line) + 1
    return int(node.start_mark.line) + 1


class _Reader:
    """A walk over one file's YAML nodes, collecting what the scan needs."""

    def __init__(self, lines: list[str], kind: str, found: YamlFile) -> None:
        self.lines = lines
        self.kind = kind
        self.found = found
        self.active: set[int] = set()
        self.visits = 0
        self.steps = 0

    def visit(
        self,
        node: yaml.Node,
        ancestors: list[yaml.MappingNode],
        path: tuple[str, ...],
    ) -> None:
        """Visit a node at ``path``: its keys, with ``[]`` for list entries.

        Raises ValueError when aliases make the file too large to walk.
        """
        if id(node) in self.active or len(path) > 64:
            return
        self.visits += 1
        if self.visits > VISIT_BUDGET:
            raise ValueError("too many YAML nodes once aliases are expanded")
        self.active.add(id(node))
        if isinstance(node, yaml.MappingNode):
            self.mapping(node, ancestors, path)
            for key, value in node.value:
                name = scalar(key) or ""
                self.visit(value, [*ancestors, node], (*path, name))
        elif isinstance(node, yaml.SequenceNode):
            for entry in node.value:
                self.visit(entry, ancestors, (*path, "[]"))
        self.active.discard(id(node))

    def mapping(
        self,
        node: yaml.MappingNode,
        ancestors: list[yaml.MappingNode],
        path: tuple[str, ...],
    ) -> None:
        """Collect PYTHONPATH settings, setup-uv use and a step's shell.

        A step is an entry of a ``steps`` list, or of a list at the top
        of the file; so a matrix entry or an input that happens to be
        called ``run`` is not read as shell.
        """
        table = self.found.expressions
        env = child(node, "env")
        # The scopes whose env: reaches a shell: the file, a job, a
        # step (of a job or an action), or a root snippet; not matrix
        # data or an input that happens to be called env.
        job = len(path) == 2 and path[0] == "jobs"
        step = is_step_path(path)
        scope = not path or job or step
        job_name = path[1] if path[:1] == ("jobs",) and len(path) > 1 else ""
        # GitHub matches an action's owner and name in any case.
        action, at, _ref = (scalar(child(node, "uses")) or "").partition("@")
        action = action.lower() if at else ""
        if scope and isinstance(env, yaml.MappingNode):
            for name, value in env.value:
                text = scalar(value)
                key = scalar(name)
                if text is None or key is None:
                    continue
                line = int(name.start_mark.line) + 1
                if key == "PYTHONPATH":
                    self.found.pythonpath.append(
                        (line, literal_word(text, table))
                    )
                # PPA011 judges a setup-uv step's env, not PPA013.
                if (
                    step
                    and action == "astral-sh/setup-uv"
                    or key.upper() not in UV_INTERPRETER_SETTINGS
                ):
                    continue
                where = "step" if step else "job" if job else "file"
                self.found.uv_env.append(
                    UvEnv(
                        line,
                        key.upper(),
                        literal_word(text, table),
                        where,
                        job_name,
                        self.steps + 1 if step else 0,
                    )
                )
        if not step:
            return
        self.steps += 1
        tolerant = child(node, "continue-on-error")
        conditional = child(node, "if") is not None or (
            tolerant is not None and scalar(tolerant) != "false"
        )
        self.found.steps.append(
            Step(
                job_name,
                self.steps,
                scalar(child(node, "id")),
                action,
                conditional=conditional,
            )
        )
        if action == "astral-sh/setup-uv":
            inputs = scalar_words(child(node, "with"), table, inputs=True)
            self.found.setup_uv.append(
                SetupUv(
                    key_line(node, "uses"),
                    inputs.get("working-directory"),
                    inputs,
                    scalar_words(env, table),
                    self.steps,
                )
            )
        run = child(node, "run")
        if isinstance(run, yaml.ScalarNode):
            # Every step's text, whatever its shell, for literal matches.
            self.found.runs.append((self.steps, str(run.value)))
            if self.is_shell(node, ancestors):
                block = self.block(node, run, ancestors)
                block.job, block.step = job_name, self.steps
                self.found.steps[-1].block = len(self.found.blocks)
                self.found.blocks.append(block)

    def scopes(
        self, node: yaml.MappingNode, ancestors: list[yaml.MappingNode]
    ) -> list[yaml.MappingNode]:
        """The mappings whose ``env`` and ``defaults`` reach a step.

        A workflow step gets the workflow's, its job's and its own; a
        composite action step only its own, as actions have no others.
        """
        if self.kind != "workflow" or not ancestors:
            return [node]
        root, job = ancestors[0], ancestors[-1]
        return [root, job, node] if job is not root else [root, node]

    def shell_of(
        self, node: yaml.MappingNode, ancestors: list[yaml.MappingNode]
    ) -> str | None:
        """The step's ``shell``, or the default that reaches it."""
        shell = scalar(child(node, "shell"))
        for scope in reversed(self.scopes(node, ancestors)[:-1]):
            if shell is None:
                defaults = child(child(scope, "defaults"), "run")
                shell = scalar(child(defaults, "shell"))
        return shell

    def is_shell(
        self, node: yaml.MappingNode, ancestors: list[yaml.MappingNode]
    ) -> bool:
        """False when the step's shell, or its default, is not POSIX-style."""
        shell = self.shell_of(node, ancestors)
        if not shell or not shell.split():
            return True
        return not NOT_SHELL.match(shell.split()[0].rsplit("/", 1)[-1])

    def block(
        self,
        node: yaml.MappingNode,
        run: yaml.ScalarNode,
        ancestors: list[yaml.MappingNode],
    ) -> Block:
        table = self.found.expressions
        env: dict[str, Word] = {}
        for scope in self.scopes(node, ancestors):
            values = child(scope, "env")
            if isinstance(values, yaml.MappingNode):
                for name, value in values.value:
                    key, text = scalar(name), scalar(value)
                    if key is not None and text is not None:
                        env[key] = literal_word(text, table)
        value = str(run.value)
        return Block(
            mark_expressions(value, table),
            self.line_map(run, value),
            env,
            self.trailing_comment(run),
        )

    def trailing_comment(self, run: yaml.ScalarNode) -> tuple[int, str] | None:
        """The comment after a plain or quoted value, on its last line."""
        if run.style in ("|", ">"):
            return None
        line = int(run.end_mark.line)
        if line >= len(self.lines):
            return None
        rest = self.lines[line][int(run.end_mark.column) :]
        found = TRAILING_COMMENT.match(rest)
        return None if found is None else (line + 1, found.group(1))

    def line_map(
        self, run: yaml.ScalarNode, value: str
    ) -> list[tuple[int, int]]:
        """Where each source line of a ``run:`` value starts in the value.

        A ``|`` block keeps its lines. Other styles join lines, so each
        line's text is found in the value in turn, past the one before;
        from a line not found as written (one with escapes) on, the
        value maps to the last line found.
        """
        first = int(run.start_mark.line)
        if run.style == "|":
            return line_starts(value, first + 2)
        last = int(run.end_mark.line)
        pieces = list(self.lines[first : last + 1]) or [""]
        pieces[-1] = pieces[-1][: int(run.end_mark.column)]
        pieces[0] = pieces[0][int(run.start_mark.column) :]
        if run.style in ("'", '"'):
            pieces[0] = pieces[0][1:]
            pieces[-1] = pieces[-1][:-1]
        number = first + 1
        if run.style == ">":
            pieces, number = pieces[1:], first + 2
        starts: list[tuple[int, int]] = []
        position = 0
        for offset, piece in enumerate(pieces):
            text = piece.strip()
            text = text.replace("''", "'") if run.style == "'" else text
            found = value.find(text, position) if text else position
            if found < 0 or (run.style == '"' and "\\" in text):
                break
            if text:
                starts.append((found, number + offset))
                position = found + len(text)
        return starts or [(0, number)]


def swapped_text(
    yblock: Block,
    expressions: list[Expression],
    swap: Callable[[re.Match[str]], str],
) -> tuple[str, list[tuple[int, int]]]:
    """The block text with markers swapped, and its line starts in bytes.

    The YAML reader maps lines by offsets into the value as written,
    with each ``${{ }}`` in full; the parser counts bytes of the
    swapped text. Both are walked once, in step, so each character is
    encoded a single time. A line that starts inside a multi-line
    expression starts, in the swapped text, where the expression's
    replacement ends, so text after the expression belongs to its
    closing line.
    """
    original = restore_expressions(yblock.text, expressions)
    pieces: list[str] = []
    starts: list[tuple[int, int]] = []
    lines = iter(yblock.starts)
    pending = next(lines, None)
    # The walk's position: characters of the original, bytes of the
    # swapped text.
    char = byte = 0
    position = 0  # in the marked text

    def map_literal(limit: int) -> None:
        """Place the line starts in the literal text up to ``limit``.

        A line that starts exactly at ``limit`` (where an expression
        opens) maps there too, before the expression's marker.
        """
        nonlocal pending, char, byte
        while pending is not None and pending[0] <= limit:
            byte += len(original[char : pending[0]].encode())
            char = pending[0]
            starts.append((byte, pending[1]))
            pending = next(lines, None)
        byte += len(original[char:limit].encode())
        char = limit

    for match in MARKER.finditer(yblock.text):
        literal = yblock.text[position : match.start()]
        name = swap(match)
        pieces += [literal, name]
        map_literal(char + len(literal))
        expression_end = char + len(expressions[int(match.group(2))].text)
        byte += len(name.encode())
        # A line starting inside the expression lands after its marker.
        while pending is not None and pending[0] < expression_end:
            starts.append((byte, pending[1]))
            pending = next(lines, None)
        char = expression_end
        position = match.end()
    tail = yblock.text[position:]
    pieces.append(tail)
    map_literal(char + len(tail))
    while pending is not None:  # a start past the text's end
        starts.append((byte, pending[1]))
        pending = next(lines, None)
    return "".join(pieces), starts
