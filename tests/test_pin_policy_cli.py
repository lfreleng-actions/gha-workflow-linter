# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Exercise the offline pin policy against small Git checkouts."""

from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import pytest
from typer.testing import CliRunner, Result

from gha_workflow_linter import cli, exit_codes
from gha_workflow_linter.allow_list_check import AllowListOutcome
from gha_workflow_linter.cli import app
from tests.conftest import strip_ansi

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

FIXTURE = Path(__file__).with_name("fixtures") / "pin_policy"
BUILD = ".github/workflows/build.yaml"
TEST = ".github/workflows/test.yaml"
COMPOSITE = ".github/actions/setup/action.yaml"
COPY = "tests/test_wiring.py"
FIRST = "0123456789abcdef" * 2 + "01234567"
NEXT = "a" * 40
ALLOW = "99887766554433221100" * 2
TAGGED = """\
jobs:
  tagged:
    steps:
      - uses: example/setup@v1
      - run: |
          uses: example/setup@ffffffffffffffffffffffffffffffffffffffff
"""


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def checkout(tmp_path: Path, request: pytest.FixtureRequest) -> Path:
    include_examples = getattr(request, "param", False)
    root = shutil.copytree(
        FIXTURE,
        tmp_path / "checkout",
        ignore=None if include_examples else shutil.ignore_patterns("examples"),
    )
    (root / ".github").mkdir()
    (root / "workflows").rename(root / ".github/workflows")
    (root / COMPOSITE).parent.mkdir(parents=True)
    (root / "composite.yaml").rename(root / COMPOSITE)
    _git(root, "init", "-q")
    _git(root, "add", ".")
    return root


def _lint(root: Path, *args: str) -> Result:
    return CliRunner().invoke(
        app,
        [
            "lint",
            str(root),
            "--action-calls",
            "off",
            "--allow-list",
            "off",
            "--stderr-merge",
            "off",
            "--python-path",
            "off",
            *args,
        ],
    )


def _findings(result: Result) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = json.loads(result.stdout)["pin_policy"][
        "findings"
    ]
    return findings


@pytest.mark.parametrize(
    ("flags", "expected"), [((), 0), (("--verify-pin-policy",), 9)]
)
def test_workflow_repository_fixture(
    checkout: Path, flags: tuple[str, ...], expected: int
) -> None:
    result = _lint(checkout, "--format", "json", *flags)

    assert result.exit_code == expected
    assert _findings(result) == [
        {
            "rule": "PP002",
            "path": COPY,
            "line": line,
            "action": "example/setup",
            "sha": FIRST,
            "comment": "v1.0.0",
            "suppressed": suppressed,
        }
        for line, suppressed in [(6, False), (7, True)]
    ]
    text = strip_ansi(_lint(checkout).output)
    assert "PP002" in text
    assert f"{COPY}:6" in text
    assert f"{COPY}:7" not in text
    assert "1 pin-policy finding(s) suppressed" in text
    shown = strip_ansi(_lint(checkout, "--show-suppressed").output)
    assert "suppressed: vendored script" in shown


@pytest.mark.parametrize("lagging", [False, True])
def test_dependabot_bump_checks_every_call(
    checkout: Path, lagging: bool
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, ".github/workflows/tagged.yaml", TAGGED)
    for name in (BUILD, TEST) if lagging else (BUILD, TEST, COMPOSITE):
        path = checkout / name
        text = path.read_text(encoding="utf-8")
        path.write_text(
            text.replace(FIRST, NEXT).replace("v1.0.0", "v2.0.0"),
            encoding="utf-8",
        )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == (9 if lagging else 0)
    findings = _findings(result)
    if lagging:
        assert {
            (
                f["rule"],
                f["path"],
                f["line"],
                f["sha"],
                f["comment"],
                f["action"],
            )
            for f in findings
        } == {
            ("PP001", BUILD, 12, NEXT, "v2.0.0", "example/setup"),
            ("PP001", TEST, 12, NEXT, "v2.0.0", "example/setup"),
            ("PP001", COMPOSITE, 10, FIRST, "v1.0.0", "example/setup"),
        }
        text = strip_ansi(_lint(checkout).output)
        assert "PP001" in text
        assert "2 distinct pins" in text
    else:
        assert findings == []


@pytest.mark.parametrize(
    ("step", "line"),
    [
        (
            "      - {{uses: example/setup@{sha}, with: "
            '{{note: "example # pin-policy-ok -- literal"}}}}\n',
            4,
        ),
        (
            '      - {{name: "example\n'
            "          # gha-workflow-linter: pin-policy-ok -- literal\n"
            '          tail", uses: example/setup@{sha}}}\n',
            6,
        ),
    ],
)
def test_agreement_suppressions_require_yaml_comments(
    checkout: Path, step: str, line: int
) -> None:
    _write(checkout, COPY, "")
    header = "jobs:\n  build:\n    steps:\n"
    _write(checkout, BUILD, header + step.format(sha=FIRST))
    _write(checkout, TEST, header + step.format(sha=NEXT))
    _write(
        checkout,
        COMPOSITE,
        "runs:\n  using: composite\n  steps:\n"
        "    # gha-workflow-linter: pin-policy-ok -- deliberate\n"
        f"    - uses: example/setup@{FIRST} # v1.0.0\n"
        f'    - {{uses: example/setup@{NEXT}, name: "# literal"}} '
        "# v2.0.0 pin-policy-ok -- deliberate\n",
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert {
        (f["rule"], f["path"], f["line"], f["comment"], f["suppressed"])
        for f in _findings(result)
    } == {
        ("PP001", BUILD, line, None, False),
        ("PP001", TEST, line, None, False),
        ("PP001", COMPOSITE, 5, "v1.0.0", True),
        ("PP001", COMPOSITE, 6, "v2.0.0", True),
    }


def test_copies_are_tracked_text_outside_excluded_paths(checkout: Path) -> None:
    _write(checkout, COPY, "")
    _write(checkout, "source.sh", f"source_sha={FIRST} # {FIRST}\n")
    _write(checkout, "settings.toml", f'sha = "{FIRST.upper()}"\n')
    _write(checkout, "tests/test_allow.py", f'ALLOW = "{ALLOW}"\n')
    for path in ("examples/ignored.py", "tests/fixtures/ignored.txt", "go.sum"):
        _write(checkout, path, FIRST)
    _write(checkout, "unrelated.txt", f"{NEXT}\n0{FIRST}f\n")
    (checkout / "binary.dat").write_bytes(b"\0" + FIRST.encode())
    _write(checkout, "large.txt", FIRST + "x" * (1024 * 1024))
    _git(checkout, "add", ".")
    _write(checkout, "untracked.txt", FIRST)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    findings = _findings(result)
    assert [(f["rule"], f["path"], f["line"], f["sha"]) for f in findings] == [
        ("PP002", "settings.toml", 1, FIRST),
        ("PP002", "source.sh", 1, FIRST),
        ("PP002", "tests/test_allow.py", 1, ALLOW),
    ]
    assert findings[-1]["action"] == "ex/.github//allow_list.txt"


@pytest.mark.parametrize("pattern_kind", ["relative", "segment", "absolute"])
def test_copy_targets_respect_exclude(
    checkout: Path, pattern_kind: str
) -> None:
    pattern = {
        "relative": COPY,
        "segment": f"{os.sep}tests{os.sep}",
        "absolute": f"{checkout / 'tests'}{os.sep}",
    }[pattern_kind]

    result = _lint(
        checkout,
        "--format",
        "json",
        "--verify-pin-policy",
        "--exclude",
        pattern,
    )

    assert result.exit_code == 0, result.output
    assert _findings(result) == []


@pytest.mark.parametrize(
    ("path", "statement", "marker"),
    [
        (COPY, 'PIN = "{sha}"', "#"),
        ("source.rs", 'let pin = "{sha}";', "//"),
        ("source.go", 'var pin = "{sha}"', "//"),
        ("source.yaml", 'pin: "{sha}"', "#"),
        ("source.lua", 'local pin = "{sha}"', "--"),
        ("source.el", '(setq pin "{sha}")', ";"),
        ("source.txt", 'pin: "{sha}"', ";"),
    ],
)
def test_directives_suppress_inline_and_preceding_copies(
    checkout: Path, path: str, statement: str, marker: str
) -> None:
    _write(checkout, COPY, "")
    copy = statement.format(sha=FIRST)
    _write(
        checkout,
        path,
        f"{copy} {marker} pin-policy-ok -- deliberate\n"
        f"{marker} gha-workflow-linter: pin-policy-ok -- deliberate\n"
        f"{copy}\n",
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (1, True),
        (3, True),
    ]


@pytest.mark.parametrize(
    ("path", "statement"),
    [
        (COPY, 'PIN = "{sha}"; note = '),
        ("source.rs", 'let pin = "{sha}"; let note = '),
    ],
)
def test_statement_separators_do_not_suppress_copies(
    checkout: Path, path: str, statement: str
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        path,
        statement.format(sha=FIRST)
        + '"literal pin-policy-ok -- not a directive";\n',
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [
        (f["path"], f["line"], f["suppressed"]) for f in _findings(result)
    ] == [(path, 1, False)]


@pytest.mark.parametrize("suffix", [".py", ".pyi"])
def test_python_form_feed_keeps_directives_on_their_own_line(
    checkout: Path, suffix: str
) -> None:
    _write(checkout, COPY, "")
    path = f"source{suffix}"
    _write(
        checkout,
        path,
        f'\fPIN = "{FIRST}"\n'
        "# gha-workflow-linter: pin-policy-ok -- applies to the next line\n"
        f'\fOTHER = "{FIRST}"\n',
    )
    _git(checkout, "add", path)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (1, False),
        (3, True),
    ]


@pytest.mark.parametrize(
    ("suffix", "delimiter", "marker"),
    [
        (".py", '"""', "#"),
        (".py", "'''", "#"),
        (".pyi", '"""', "#"),
        (".pyi", "'''", "#"),
        (".toml", '"""', "#"),
        (".toml", "'''", "#"),
        (".js", "`", "//"),
        (".jsx", "`", "//"),
        (".ts", "`", "//"),
        (".tsx", "`", "//"),
        (".go", "`", "//"),
    ],
)
@pytest.mark.parametrize("preceding", [False, True])
def test_multiline_strings_do_not_suppress_copies(
    checkout: Path, suffix: str, delimiter: str, marker: str, preceding: bool
) -> None:
    _write(checkout, COPY, "")
    directive = f"{marker} gha-workflow-linter: pin-policy-ok -- literal"
    contents = (
        f"{directive}\n{FIRST}"
        if preceding
        else f"{FIRST} {marker} pin-policy-ok -- literal"
    )
    path = f"source{suffix}"
    _write(
        checkout,
        path,
        f"value = {delimiter}\n{contents}\n{delimiter}\n"
        f'pin = "{FIRST}" {marker} pin-policy-ok -- real comment\n'
        f"{directive}\n"
        f'other_pin = "{FIRST}"\n',
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (3 if preceding else 2, False),
        (5 if preceding else 4, True),
        (7 if preceding else 6, True),
    ]


@pytest.mark.parametrize("suffix", [".yaml", ".yml"])
@pytest.mark.parametrize("style", ["|", ">-", '"', "'"])
@pytest.mark.parametrize("preceding", [False, True])
def test_yaml_scalars_do_not_suppress_copies(
    checkout: Path, suffix: str, style: str, preceding: bool
) -> None:
    _write(checkout, COPY, "")
    directive = "# gha-workflow-linter: pin-policy-ok -- literal"
    contents = (
        f"{directive}\n  {FIRST}"
        if preceding
        else f"{FIRST} # pin-policy-ok -- literal"
    )
    if style in {'"', "'"}:
        value = f"{style}\n  {contents}\n  {style}"
    else:
        value = f"{style}\n  {contents}"
    _write(
        checkout,
        f"source{suffix}",
        f"value: {value}\n"
        f"pin: {FIRST} # pin-policy-ok -- real comment\n"
        "---\n"
        "# gha-workflow-linter: pin-policy-ok -- real comment\n"
        f"other_pin: {FIRST}\n",
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)][0] == (
        3 if preceding else 2,
        False,
    )
    assert [f["suppressed"] for f in _findings(result)] == [False, True, True]


def test_go_literals_do_not_expose_comment_markers(checkout: Path) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        "source.go",
        "var quote, tick = '\\'', \"\\\"`\" /* ` // */\n"
        "var raw = `\n"
        f"{FIRST} // pin-policy-ok -- literal\n"
        "\\`\n"
        f'var pin = "{FIRST}" // pin-policy-ok -- deliberate\n'
        f'var other = "{FIRST}" + "\n'
        "// gha-workflow-linter: pin-policy-ok -- unterminated\n"
        f'var last = "{FIRST}"\n',
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (3, False),
        (5, True),
        (6, False),
        (8, False),
    ]


def test_toml_multiline_quote_runs_preserve_real_comments(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        "source.toml",
        'value = """escaped \\"""\r\n'
        f"{FIRST} # pin-policy-ok -- literal\r\n"
        '"""""\r\n'
        f"'pin#name' = '{FIRST}' # pin-policy-ok -- deliberate\r\n",
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (2, False),
        (4, True),
    ]


@pytest.mark.parametrize(
    ("path", "opener", "indent"),
    [
        ("source.sh", "<<'DATA'", ""),
        ("source.bash", '<<-"DATA"', "\t"),
        ("source.sh", "<<DATA", ""),
    ],
)
def test_shell_heredoc_content_cannot_suppress_copies(
    checkout: Path, path: str, opener: str, indent: str
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        path,
        f"cat {opener}\n"
        f"{indent}{FIRST} # pin-policy-ok -- literal\n"
        f"{indent}# gha-workflow-linter: pin-policy-ok -- literal\n"
        f"{indent}{FIRST}\n"
        f"{indent}DATA\n"
        f'pin="{FIRST}" # pin-policy-ok -- deliberate\n'
        "  # gha-workflow-linter: pin-policy-ok -- deliberate\n"
        f'other_pin="{FIRST}"\n',
    )
    _git(checkout, "add", path)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (2, False),
        (4, False),
        (6, True),
        (8, True),
    ]


@pytest.mark.parametrize(
    "body",
    [
        f"DATA # literal\n{FIRST} # pin-policy-ok",
        f" DATA\n{FIRST} # pin-policy-ok",
        f"continued \\\nDATA\n{FIRST} # pin-policy-ok",
    ],
)
def test_shell_heredoc_delimiter_must_end_the_body(
    checkout: Path, body: str
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, "source.sh", f"cat <<DATA\n{body}\nDATA\n")
    _git(checkout, "add", "source.sh")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        ("source.sh", False)
    ]


@pytest.mark.parametrize(
    "expression",
    [
        "`outer ${{value: `nested\n// pin-policy-ok\n{sha}\n`}} tail`",
        "`escaped \\`\n{sha} // pin-policy-ok\n`",
        "`unterminated\n// gha-workflow-linter: pin-policy-ok\n{sha}",
        "/*\n// gha-workflow-linter: pin-policy-ok\n{sha}\n*/",
    ],
)
def test_template_lexical_state_does_not_expose_directives(
    checkout: Path, expression: str
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, "source.ts", expression.replace("{sha}", FIRST))
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        ("source.ts", False)
    ]


def test_real_comments_in_template_expressions_suppress_copies(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        "source.js",
        f'`template ${{"{FIRST}" // pin-policy-ok -- deliberate\n}} tail`',
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        ("source.js", True)
    ]


@pytest.mark.parametrize(
    ("suffix", "prefix"),
    [
        (".js", "const marker = /`/;"),
        (".ts", r"const marker: RegExp = /[`/\]]/g;"),
        (".js", r"if (ready) /\`/.test(path);"),
        (".tsx", "const marker = `nested ${/`}/.test(path)}`;"),
    ],
)
def test_regex_literals_do_not_change_template_or_comment_state(
    checkout: Path, suffix: str, prefix: str
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        f"source{suffix}",
        f"{prefix}\n"
        "const template = `\n"
        f"{FIRST} // pin-policy-ok -- literal\n"
        "`;\n"
        f'const ratio = "{FIRST}".length / 2; // pin-policy-ok -- deliberate\n'
        "// gha-workflow-linter: pin-policy-ok -- deliberate\n"
        f'const pin = "{FIRST}";\n',
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (3, False),
        (5, True),
        (7, True),
    ]


@pytest.mark.parametrize("quote", ['"', "'"])
@pytest.mark.parametrize("ending", ["", "\\"])
def test_unterminated_strings_do_not_expose_comment_markers(
    checkout: Path, quote: str, ending: str
) -> None:
    _write(
        checkout,
        COPY,
        f'PIN = "{FIRST}" + {quote}'
        + f"\\{quote}" * 8192
        + " # pin-policy-ok"
        + ending,
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        (COPY, False)
    ]


@pytest.mark.parametrize(
    "declaration",
    [
        "const SOURCE: &'static str",
        "let source: &'a str",
        "'label: loop { let source",
        "let character = 'x'; let source",
        "let character = '\\''; let source",
    ],
)
def test_rust_apostrophes_preserve_inline_suppression(
    checkout: Path, declaration: str
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        "source.rs",
        f'{declaration} = "{FIRST}"; // pin-policy-ok -- vendored script\n',
    )
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        ("source.rs", True)
    ]


@pytest.mark.parametrize("linked", [BUILD, COMPOSITE, "examples/caller.yaml"])
def test_selected_files_do_not_unprotect_other_policy_inputs(
    checkout: Path, linked: str
) -> None:
    target = checkout.parent / "results.json"
    original = (checkout / BUILD).read_text(encoding="utf-8")
    target.write_text(original, encoding="utf-8")
    link = checkout / linked
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.exists():
        link.rename(link.with_suffix(".original"))
    link.symlink_to(target)

    result = _lint(
        checkout,
        "--files",
        TEST,
        "--json-output",
        str(target),
    )

    assert result.exit_code == exit_codes.RUNTIME_ERROR
    assert "through a link" in strip_ansi(result.output)
    assert target.read_text(encoding="utf-8") == original


@pytest.mark.parametrize("linked", [BUILD, COMPOSITE])
def test_external_linked_sources_participate_in_agreement(
    checkout: Path, linked: str
) -> None:
    _write(checkout, COPY, "")
    link = checkout / linked
    target = checkout.parent / "external.yaml"
    target.write_text(
        link.read_text(encoding="utf-8").replace(FIRST, NEXT),
        encoding="utf-8",
    )
    link.rename(link.with_suffix(".original"))
    link.symlink_to(target)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert json.loads(result.stdout)["pin_policy"]["problems"] == []
    assert {(f["rule"], f["path"], f["sha"]) for f in _findings(result)} == {
        ("PP001", name, NEXT if name == linked else FIRST)
        for name in (BUILD, TEST, COMPOSITE)
    }


@pytest.mark.parametrize("verify", [False, True])
@pytest.mark.parametrize(
    ("broken", "cyclic"),
    [
        (".github/workflows/broken.yaml", False),
        (".github/workflows/broken.yaml", True),
        ("examples/broken.yaml", False),
        ("actions/broken/action.yaml", False),
        ("actions/broken/action.yaml", True),
    ],
)
def test_broken_sources_preserve_readable_findings(
    checkout: Path, broken: str, verify: bool, cyclic: bool
) -> None:
    path = checkout / COMPOSITE
    path.write_text(path.read_text().replace(FIRST, NEXT))
    link = checkout / broken
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(link if cyclic else checkout / "missing.yaml")

    result = _lint(
        checkout,
        "--format",
        "json",
        *(["--verify-pin-policy"] if verify else []),
    )

    assert result.exit_code == (9 if verify else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert len(problems) == 1
    assert broken in problems[0]
    assert {(f["rule"], f["path"]) for f in _findings(result)} == {
        ("PP001", BUILD),
        ("PP001", TEST),
        ("PP001", COMPOSITE),
        ("PP002", COPY),
    }


@pytest.mark.parametrize("verify", [False, True])
@pytest.mark.parametrize("cyclic", [False, True])
def test_broken_action_cannot_pass_verification(
    checkout: Path, verify: bool, cyclic: bool
) -> None:
    _write(checkout, COPY, "")
    link = checkout / "actions/broken/action.yaml"
    link.parent.mkdir(parents=True)
    link.symlink_to(link if cyclic else checkout / "missing.yaml")

    result = _lint(
        checkout,
        "--format",
        "json",
        *(["--verify-pin-policy"] if verify else []),
    )

    assert result.exit_code == (1 if verify else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert len(problems) == 1
    assert str(link) in problems[0]
    assert _findings(result) == []


@pytest.mark.parametrize(
    "exclude", [None, ".github/workflows", f".github{os.sep}workflows{os.sep}"]
)
def test_excluded_dangling_workflows_link_is_not_a_problem(
    checkout: Path, exclude: str | None
) -> None:
    _write(checkout, COPY, "")
    workflows = checkout / ".github/workflows"
    shutil.rmtree(workflows)
    workflows.symlink_to(checkout / "missing", target_is_directory=True)

    result = _lint(
        checkout,
        "--format",
        "json",
        "--verify-pin-policy",
        *(["--exclude", exclude] if exclude else []),
    )

    assert result.exit_code == (0 if exclude else 1)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    if exclude:
        assert problems == []
    else:
        assert len(problems) == 1
        assert str(workflows) in problems[0]
    assert _findings(result) == []


def test_gitignored_dangling_workflows_link_is_not_a_problem(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    shutil.rmtree(checkout / ".github/workflows")
    _git(checkout, "add", "-u", ".github/workflows")
    _write(checkout, ".github/dependabot.yml", "version: 2\nupdates: []\n")
    _git(checkout, "add", ".github/dependabot.yml")
    _write(checkout, ".gitignore", ".github/workflows\n")
    (checkout / ".github/workflows").symlink_to(
        checkout / "missing", target_is_directory=True
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert json.loads(result.stdout)["pin_policy"]["problems"] == []
    assert _findings(result) == []


@pytest.mark.parametrize(
    "pattern",
    ["examples/**/*.yaml", "examples/*/*.yaml", "examples/optional/*.yaml"],
)
@pytest.mark.parametrize(
    "state", ["missing", "dangling", "ignored", "file", "directory"]
)
def test_supplemental_missing_directory_links_are_reported(
    checkout: Path, pattern: str, state: str
) -> None:
    _write(checkout, COPY, "")
    examples = checkout / "examples"
    if state in {"dangling", "ignored"}:
        examples.symlink_to("missing", target_is_directory=True)
    if state == "ignored":
        _write(checkout, ".gitignore", "examples\n")
    if state == "file":
        _write(checkout, "not-a-directory", "")
        examples.symlink_to("not-a-directory")
    if state == "directory":
        (checkout / "empty").mkdir()
        examples.symlink_to("empty", target_is_directory=True)
    _write(
        checkout, "linter.yaml", f"allow_list:\n  extra_globs: ['{pattern}']\n"
    )

    result = _lint(
        checkout,
        "--config",
        str(checkout / "linter.yaml"),
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == (1 if state == "dangling" else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    if state == "dangling":
        assert len(problems) == 1
        assert pattern in problems[0]
        assert str(examples) in problems[0]
        assert "No such file or directory" in problems[0]
    else:
        assert problems == []
    assert _findings(result) == []


@pytest.mark.parametrize("source", [".github/workflows", "tools/action.yaml"])
@pytest.mark.parametrize("cyclic", [False, True])
def test_broken_source_links_into_gitignored_targets_are_not_problems(
    checkout: Path, source: str, cyclic: bool
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, ".gitignore", "node_modules/\n")
    dependency = checkout / "node_modules"
    dependency.mkdir()
    hop = dependency / "hop"
    hop.symlink_to("hop" if cyclic else "missing")
    link = checkout / source
    if source == ".github/workflows":
        shutil.rmtree(link)
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(hop)
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert json.loads(result.stdout)["pin_policy"]["problems"] == []
    assert _findings(result) == []


@pytest.mark.parametrize("pattern", ["examples/**/*.yaml", "examples/*/*.yaml"])
def test_supplemental_directory_link_cycle_cannot_pass_verification(
    checkout: Path, pattern: str
) -> None:
    _write(checkout, COPY, "")
    examples = checkout / "examples"
    examples.symlink_to("examples", target_is_directory=True)
    config = checkout / "linter.yaml"
    _write(
        checkout, config.name, f"allow_list:\n  extra_globs: ['{pattern}']\n"
    )

    result = _lint(
        checkout,
        "--config",
        str(config),
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == 1
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert len(problems) == 1
    assert f"{pattern!r}: Cannot resolve {examples}:" in problems[0]
    assert _findings(result) == []


@pytest.mark.parametrize("verify", [False, True])
def test_supplemental_link_cycle_cannot_pass_verification(
    checkout: Path, verify: bool
) -> None:
    _write(checkout, COPY, "")
    examples = checkout / "examples"
    examples.mkdir()
    (examples / "a.yaml").symlink_to("b.yaml")
    (examples / "b.yaml").symlink_to("a.yaml")

    result = _lint(
        checkout,
        "--format",
        "json",
        *(["--verify-pin-policy"] if verify else []),
    )

    assert result.exit_code == (1 if verify else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert len(problems) == 2
    assert {problem.split(": ", 2)[1] for problem in problems} == {
        f"Cannot resolve {examples / name}" for name in ("a.yaml", "b.yaml")
    }
    assert _findings(result) == []


@pytest.mark.parametrize("skipped", ["exclude", "gitignore"])
@pytest.mark.parametrize(
    ("broken", "target"),
    [
        (".github/workflows/broken.yaml", "broken.yaml"),
        ("tools/action.yaml", "missing.yaml"),
    ],
)
def test_skipped_broken_source_is_not_a_problem(
    checkout: Path, skipped: str, broken: str, target: str
) -> None:
    _write(checkout, COPY, "")
    link = checkout / broken
    link.parent.mkdir(parents=True, exist_ok=True)
    # A tracked neighbour keeps tools/ from collapsing to one ignored entry.
    _write(checkout, "tools/notes.txt", "kept\n")
    _git(checkout, "add", "tools/notes.txt")
    link.symlink_to(target)
    flags: list[str] = []
    if skipped == "exclude":
        flags = ["--exclude", broken]
    else:
        _write(checkout, ".gitignore", f"{broken}\n")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy", *flags)

    assert result.exit_code == 0
    assert json.loads(result.stdout)["pin_policy"]["problems"] == []
    assert _findings(result) == []


def test_workflow_cycle_cannot_pass_verification(checkout: Path) -> None:
    _write(checkout, COPY, "")
    workflows = checkout / ".github/workflows"
    (workflows / "a.yaml").symlink_to("b.yaml")
    (workflows / "b.yaml").symlink_to("a.yaml")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 1
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert len(problems) == 2
    assert {problem.split(": ", 1)[0] for problem in problems} == {
        f"Cannot resolve {workflows / name}" for name in ("a.yaml", "b.yaml")
    }
    assert _findings(result) == []


@pytest.mark.parametrize("configured", [False, True])
@pytest.mark.parametrize("extension", [".yaml", ".yml", ".workflow"])
def test_skipped_action_definitions_are_not_copy_targets(
    checkout: Path, configured: bool, extension: str
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        f"custom-action/action{extension}",
        (checkout / COMPOSITE).read_text(),
    )
    _write(
        checkout,
        "linter.yaml",
        "scan_extensions: [.yaml, .yml, .workflow]\n"
        + ("skip_actions: true\n" if configured else ""),
    )
    _git(checkout, "add", ".")

    result = _lint(
        checkout,
        "--config",
        str(checkout / "linter.yaml"),
        "--format",
        "json",
        "--verify-pin-policy",
        *([] if configured else ["--skip-actions"]),
    )

    assert result.exit_code == 0
    assert _findings(result) == []
    assert json.loads(result.stdout)["pin_policy"]["problems"] == []


@pytest.mark.parametrize(
    "source",
    [
        "jobs:\n  build:\n    steps:\n      - with:\n"
        "          config: '@{sha}'\n",
        "on:\n  workflow_call:\n    inputs:\n      harden_runner_allowlist:\n"
        "        default: '@{sha}'\n",
        "env:\n  HARDEN_RUNNER_ALLOWLIST: '@{sha}'\n",
        "env: {{HARDEN_RUNNER_ALLOWLIST: '@{sha}', OTHER_ALLOWLIST: '@main'}}\n",
    ],
)
@pytest.mark.parametrize("verify", [False, True])
@pytest.mark.parametrize("configured", [False, True])
def test_shorthand_pins_require_an_organisation_for_policy_verification(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    source: str,
    verify: bool,
    configured: bool,
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY_OWNER", raising=False)
    _write(checkout, BUILD, source.format(sha=ALLOW))
    _write(checkout, COPY, f'PIN = "{ALLOW}"\n')
    args = ["--allow-list-org", "example"] if configured else []
    if verify:
        args.append("--verify-pin-policy")

    result = _lint(checkout, "--format", "json", *args)

    assert result.exit_code == ((9 if configured else 1) if verify else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    if configured:
        assert problems == []
        assert [(f["path"], f["sha"]) for f in _findings(result)] == [
            (COPY, ALLOW)
        ]
    else:
        assert _findings(result) == []
        assert len(problems) == 1
        assert BUILD in problems[0]
        assert "--allow-list-org" in problems[0]


@pytest.mark.parametrize(
    ("mode", "reason"),
    [
        (
            "fix",
            "rewriting mirrored copies is not implemented yet (#508 phase 3)",
        ),
        ("update", "does not advance pins"),
    ],
)
def test_unsupported_modes_give_a_reason(
    checkout: Path, mode: str, reason: str
) -> None:
    result = _lint(checkout, "--pin-policy", mode)
    output = strip_ansi(result.output)

    assert result.exit_code == 1
    assert f"--pin-policy does not support mode '{mode}'" in output
    assert reason in " ".join(output.split())
    assert "Supported modes: off, report" in output


def test_off_does_not_scan_or_enforce(checkout: Path) -> None:
    result = _lint(
        checkout,
        "--pin-policy",
        "off",
        "--verify-pin-policy",
        "--format",
        "json",
    )

    assert result.exit_code == 0
    document = json.loads(result.stdout)
    assert document["checks"]["pin-policy"] == {"mode": "off", "ran": False}
    assert _findings(result) == []


def test_pin_policy_exit_code_precedence() -> None:
    assert exit_codes.PIN_POLICY_FOUND == 9
    assert exit_codes.combine(exit_codes.DEFECTS_FOUND, 9) == 9
    assert exit_codes.combine(9, exit_codes.STDERR_MERGE_FOUND) == 8


def test_multi_repo_keeps_pin_agreement_and_copies_separate(
    checkout: Path,
) -> None:
    _write(checkout, COPY, f'OTHER = "{NEXT}"\n')
    other = checkout.parent / "other"
    _write(
        other,
        TEST,
        (checkout / TEST).read_text(encoding="utf-8").replace(FIRST, NEXT),
    )
    _write(other, "pin.txt", f"{NEXT}\n{FIRST}\n")
    _git(other, "init", "-q")
    _git(other, "add", ".")

    result = _lint(
        checkout.parent,
        "--multi-repo",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == 9
    repositories = json.loads(result.stdout)["repositories"]
    assert [entry["exit_code"] for entry in repositories] == [0, 9]
    assert [
        [
            (f["rule"], f["line"])
            for f in entry["results"]["pin_policy"]["findings"]
        ]
        for entry in repositories
    ] == [[], [("PP002", 1)]]


@pytest.mark.parametrize("stage", ["actions", "allow-list"])
def test_policy_reports_pins_after_online_rewrites(
    checkout: Path, stage: str
) -> None:
    _write(checkout, COPY, "" if stage == "actions" else f'PIN = "{NEXT}"\n')
    if stage == "actions":
        path = checkout / COMPOSITE
        path.write_text(path.read_text().replace(FIRST, NEXT))

    def rewrite(
        *_args: object, **_kwargs: object
    ) -> tuple[cli._AutoFixOutcome, AllowListOutcome | None]:
        changed: dict[Path, list[dict[str, str]]] = {}
        fixed_lines: frozenset[tuple[str, int]] = frozenset()
        for name in (
            (BUILD, TEST, COMPOSITE) if stage == "actions" else (BUILD,)
        ):
            path = checkout / name
            text = path.read_text().replace(
                FIRST if stage == "actions" else ALLOW, NEXT
            )
            path.write_text(text)
            if stage == "actions":
                changed[path] = [{"line_number": "12"}]
            else:
                fixed_lines = frozenset({(str(path), 17)})
        return (
            cli._AutoFixOutcome(changed, {}, {}),
            AllowListOutcome([], {}, {}, 0, True, fixed_lines),
        )

    with patch.object(cli, "_run_online_stages", side_effect=rewrite):
        result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == (1 if stage == "actions" else 9)
    assert [(f["rule"], f["path"], f["sha"]) for f in _findings(result)] == (
        [] if stage == "actions" else [("PP002", COPY, NEXT)]
    )


def test_copy_targets_exclude_only_discovered_workflows_and_actions(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, "linter.yaml", "scan_extensions: [.yaml, .workflow]\n")
    custom = ".github/workflows/build.workflow"
    (checkout / BUILD).rename(checkout / custom)
    action = ".github/actions/custom/action.workflow"
    _write(checkout, action, (checkout / COMPOSITE).read_text())
    target = ".github/workflows/config/pins.yaml"
    _write(checkout, target, f'pin: "{FIRST}"\n')
    _git(checkout, "add", ".")

    result = _lint(
        checkout,
        "--config",
        str(checkout / "linter.yaml"),
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == 9
    assert [(f["rule"], f["path"]) for f in _findings(result)] == [
        ("PP002", target)
    ]


@pytest.mark.parametrize("failure", ["walk", "probe"])
@pytest.mark.parametrize("verify", [False, True])
def test_incomplete_discovery_cannot_pass_verification(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
    verify: bool,
) -> None:
    for name in (COPY, BUILD, TEST, COMPOSITE):
        _write(checkout, name, "")
    locked = checkout / ".github/workflows"
    error = PermissionError(errno.EACCES, "Permission denied", str(locked))
    if failure == "walk":

        def walk(
            _root: Path, *, onerror: Callable[[OSError], None]
        ) -> Iterator[tuple[str, list[str], list[str]]]:
            onerror(error)
            return iter([])

        monkeypatch.setattr("gha_workflow_linter.scanner.os.walk", walk)
    else:
        original_stat = Path.stat

        def stat_path(
            path: Path, *, follow_symlinks: bool = True
        ) -> os.stat_result:
            if path == locked:
                raise error
            return original_stat(path, follow_symlinks=follow_symlinks)

        monkeypatch.setattr(Path, "stat", stat_path)

    result = _lint(
        checkout,
        "--format",
        "json",
        *(["--verify-pin-policy"] if verify else []),
    )

    assert result.exit_code == (1 if verify else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert problems
    assert all("Permission denied" in problem for problem in problems)


@pytest.mark.parametrize("exclude", ["vendor", f"vendor{os.sep}"])
def test_excluded_walk_error_warns_without_failing_verification(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    exclude: str,
) -> None:
    _write(checkout, COPY, "")
    locked = checkout / "vendor"
    locked.mkdir()
    real_scandir = os.scandir

    def scandir(path: str | Path) -> Iterator[os.DirEntry[str]]:
        if Path(path) == locked:
            raise PermissionError(
                errno.EACCES, "Permission denied", str(locked)
            )
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    report = checkout.parent / "report.json"
    result = _lint(
        checkout,
        "--json-output",
        str(report),
        "--verify-pin-policy",
        "--exclude",
        exclude,
    )

    assert result.exit_code == 0
    policy = json.loads(report.read_text(encoding="utf-8"))["pin_policy"]
    assert policy["problems"] == []
    assert policy["findings"] == []
    assert "Error scanning directory" in strip_ansi(result.stderr)


@pytest.mark.parametrize(
    ("verify", "exclude"), [(False, False), (True, False), (True, True)]
)
def test_unlistable_linked_workflows_report_incomplete_scan(
    checkout: Path, monkeypatch: pytest.MonkeyPatch, verify: bool, exclude: bool
) -> None:
    _write(checkout, COPY, f'PIN = "{FIRST}"  # pin-policy-ok -- deliberate\n')
    workflows = checkout / ".github/workflows"
    workflows.rename(checkout.parent / "external")
    workflows.symlink_to(checkout.parent / "external", target_is_directory=True)
    real_scandir = os.scandir

    def scandir(path: str | Path) -> Iterator[os.DirEntry[str]]:
        if Path(path) == workflows:
            raise PermissionError(
                errno.EACCES, "Permission denied", str(workflows)
            )
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    result = _lint(
        checkout,
        "--format",
        "json",
        *(["--verify-pin-policy"] if verify else []),
        *(["--exclude", str(workflows)] if exclude else []),
    )

    assert result.exit_code == (1 if verify and not exclude else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    if exclude:
        assert problems == []
    else:
        assert len(problems) == 1
        assert str(workflows) in problems[0]
        assert "Permission denied" in problems[0]
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        (COPY, True)
    ]


@pytest.mark.parametrize("pattern", ["examples/**/*.yaml", "examples/*/*.yaml"])
@pytest.mark.parametrize("verify", [False, True])
def test_unreadable_supplemental_directory_reports_incomplete_scan(
    checkout: Path,
    monkeypatch: pytest.MonkeyPatch,
    pattern: str,
    verify: bool,
) -> None:
    external = checkout.parent / "external"
    for directory, sha in [("open", NEXT), ("locked", FIRST)]:
        _write(
            external,
            f"{directory}/caller.yaml",
            f"env:\n  HARDEN_RUNNER_ALLOWLIST: ex/.github//allow_list.txt@{sha}\n",
        )
    examples = checkout / "examples"
    examples.symlink_to(external, target_is_directory=True)
    _write(
        checkout, "linter.yaml", f"allow_list:\n  extra_globs: ['{pattern}']\n"
    )
    _write(checkout, COPY, f'PIN = "{NEXT}"  # pin-policy-ok -- deliberate\n')
    real_scandir = os.scandir
    locked = examples / "locked"

    def scandir(path: str | Path) -> Iterator[os.DirEntry[str]]:
        if Path(path) == locked:
            raise PermissionError(
                errno.EACCES, "Permission denied", str(locked)
            )
        return real_scandir(path)

    monkeypatch.setattr(os, "scandir", scandir)
    result = _lint(
        checkout,
        "--config",
        str(checkout / "linter.yaml"),
        "--format",
        "json",
        *(["--verify-pin-policy"] if verify else []),
    )

    assert result.exit_code == (1 if verify else 0)
    problems = json.loads(result.stdout)["pin_policy"]["problems"]
    assert len(problems) == 1
    assert pattern in problems[0]
    assert str(locked) in problems[0]
    assert [(f["path"], f["suppressed"]) for f in _findings(result)] == [
        (COPY, True)
    ]


@pytest.mark.parametrize("ordinary_workflows", [False, True])
@pytest.mark.parametrize("custom_glob", [False, True])
def test_supplemental_allow_list_pins_are_copy_sources(
    checkout: Path, ordinary_workflows: bool, custom_glob: bool
) -> None:
    _write(checkout, COPY, f'PIN = "{NEXT}"\n')
    if not ordinary_workflows:
        for name in (BUILD, TEST, COMPOSITE):
            (checkout / name).rename(
                checkout / Path(name).name.replace(".yaml", ".txt")
            )
    directory = "callers" if custom_glob else "examples"
    _write(
        checkout,
        f"{directory}/caller.yaml",
        f"env:\n  HARDEN_RUNNER_ALLOWLIST: ex/.github//allow_list.txt@{NEXT}\n",
    )
    args = []
    if custom_glob:
        _write(
            checkout,
            "linter.yaml",
            "allow_list:\n  extra_globs: [callers/*.yaml]\n",
        )
        args = ["--config", str(checkout / "linter.yaml")]
    _git(checkout, "add", ".")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy", *args)

    assert result.exit_code == 9
    assert [
        (f["rule"], f["path"], f["sha"], f["action"]) for f in _findings(result)
    ] == [("PP002", COPY, NEXT, "ex/.github//allow_list.txt")]
