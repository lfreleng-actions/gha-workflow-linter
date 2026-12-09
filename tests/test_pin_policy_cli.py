# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Exercise the offline pin policy against small Git checkouts."""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
from typing import Any

import pytest
from typer.testing import CliRunner, Result

from gha_workflow_linter.cli import app
from tests.conftest import strip_ansi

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

pytestmark = pytest.mark.xfail(strict=True, reason="pin policy not implemented")


def _git(root: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=root, check=True, capture_output=True)


def _write(root: Path, name: str, text: str) -> None:
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    root = shutil.copytree(FIXTURE, tmp_path / "checkout")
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


@pytest.mark.parametrize("marker", ["#", "//", "--", ";"])
def test_directives_suppress_inline_and_preceding_copies(
    checkout: Path, marker: str
) -> None:
    _write(
        checkout,
        COPY,
        f'inline = "{FIRST}" {marker} pin-policy-ok -- deliberate\n'
        f"{marker} gha-workflow-linter: pin-policy-ok -- deliberate\n"
        f'preceded = "{FIRST}"\n',
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert [(f["line"], f["suppressed"]) for f in _findings(result)] == [
        (1, True),
        (3, True),
    ]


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
