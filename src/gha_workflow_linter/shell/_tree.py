# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""The tree-sitter-bash parse, and helpers over its nodes."""

from __future__ import annotations

from typing import TYPE_CHECKING

from tree_sitter import Language
import tree_sitter_bash

if TYPE_CHECKING:
    from tree_sitter import Node

BASH = Language(tree_sitter_bash.language())


def node_text(src: bytes, node: Node) -> str:
    """The source text of a node."""
    return src[node.start_byte : node.end_byte].decode("utf-8", "replace")


def has_exact_heredoc_end(src: bytes, redirect: Node) -> bool:
    """Check that a parsed heredoc closes at a complete delimiter line."""
    nodes = {child.type: child for child in redirect.named_children}
    start = nodes.get("heredoc_start")
    body = nodes.get("heredoc_body")
    end = nodes.get("heredoc_end")
    if start is None or body is None or end is None or end.is_missing:
        return False
    # The scanner can consume just a prefix of the opening or closing word.
    after_start = src[start.end_byte : start.end_byte + 1]
    after_end = src[end.end_byte : end.end_byte + 1]
    if after_start not in b" \t\n;&|()<>" or after_end not in (b"\n", b""):
        return False
    line_start = end.start_byte - end.start_point.column
    indent = src[line_start : end.start_byte]
    if indent and (redirect.children[0].type != "<<-" or indent.strip(b"\t")):
        return False
    delimiter = src[start.start_byte : start.end_byte]
    if any(mark in delimiter for mark in (b"'", b'"', b"\\")):
        return True

    # Only unquoted heredocs join a backslash-newline before testing the end.
    previous_end = line_start - 1
    offset = previous_end
    while offset > body.start_byte and src[offset - 1] == ord("\\"):
        offset -= 1
    return (previous_end - offset) % 2 == 0


def statement_redirects(command: Node) -> list[Node]:
    """The redirects tree-sitter hangs on the statement around ``command``.

    They follow a command directly, or a pipeline whose last stage it
    is (``true | cat <<EOF``): they belong to that stage.
    """
    parent = command.parent
    if parent is not None and parent.type == "pipeline":
        stages = [c for c in parent.children if c.is_named]
        if stages[-1:] != [command]:
            return []
        command, parent = parent, parent.parent
    if (
        parent is None
        or parent.type != "redirected_statement"
        or parent.children[0] != command
    ):
        return []
    return parent.children[1:]
