# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Check repository-local minimums and coupled files through the CLI."""

from __future__ import annotations

import json
import shutil
from typing import TYPE_CHECKING

import pytest

from tests.conftest import strip_ansi
from tests.test_pin_policy_cli import (
    ALLOW,
    BUILD,
    COMPOSITE,
    COPY,
    FIRST,
    FIXTURE,
    NEXT,
    TEST,
    _findings,
    _git,
    _lint,
    _write,
)
from tests.test_pin_policy_cli import checkout as checkout

if TYPE_CHECKING:
    from pathlib import Path

POLICY = ".github/pin-policy.yaml"
VENDOR = "vendor/setup.txt"
COUPLING = f"couplings:\n  - action: example/setup\n    path: {VENDOR}\n"


@pytest.mark.xfail(strict=True, reason="Pin policy configuration not yet read")
def test_policy_fixture(checkout: Path) -> None:
    shutil.copyfile(FIXTURE / "pin-policy.yaml", checkout / POLICY)
    _write(checkout, VENDOR, f"# vendored from example/setup@{FIRST}\n")
    _git(checkout, "add", POLICY, VENDOR)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["rule"], f["path"], f["sha"]) for f in _findings(result)] == [
        ("PP002", COPY, FIRST),
        ("PP002", COPY, FIRST),
        ("PP003", BUILD, ALLOW),
    ]


@pytest.mark.xfail(strict=True, reason="Minimum versions not yet checked")
def test_minimums_follow_call_site_comments(checkout: Path) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        POLICY,
        "minimums:\n  example/setup/init: v1.2.0\n"
        "  example/setup/run: 1.10.0\n",
    )
    _write(
        checkout,
        BUILD,
        "jobs:\n  build:\n    steps:\n"
        f"      - uses: example/setup/init@{FIRST} # v1.2.0\n"
        f"      - uses: example/setup/init@{FIRST} # 1.11.0\n"
        f"      - uses: example/setup/run@{NEXT} # v1.2.0\n"
        f"      - uses: example/setup/run@{NEXT}\n"
        f"      - uses: example/setup/run@{NEXT} # release\n"
        f"      - uses: example/setup/run@{NEXT} # pin-policy-ok -- deliberate\n",
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [
        (
            f["path"],
            f["line"],
            f["action"],
            f["sha"],
            f["comment"],
            f["minimum"],
            f["suppressed"],
        )
        for f in _findings(result)
        if f["rule"] == "PP003"
    ] == [
        (BUILD, 6, "example/setup/run", NEXT, "v1.2.0", "1.10.0", False),
        (BUILD, 7, "example/setup/run", NEXT, None, "1.10.0", False),
        (BUILD, 8, "example/setup/run", NEXT, "release", "1.10.0", False),
        (BUILD, 9, "example/setup/run", NEXT, None, "1.10.0", True),
    ]
    text = " ".join(strip_ansi(_lint(checkout).output).split())
    assert "PP003" in text
    assert "no version comment" in text
    assert "minimum 1.10.0" in text


@pytest.mark.parametrize("marker", ["#", "//", "--", "<!--"])
@pytest.mark.xfail(strict=True, reason="Coupled headers not yet recognised")
def test_coupled_header_exempts_only_its_sha(
    checkout: Path, marker: str
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING)
    closing = " -->" if marker == "<!--" else ""
    _write(
        checkout,
        VENDOR,
        f"{marker} vendored from example/setup@{FIRST.upper()}{closing}\n"
        f"{marker} Another copy: {FIRST}\n",
    )
    _git(checkout, "add", VENDOR)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["rule"], f["path"], f["line"]) for f in _findings(result)] == [
        ("PP002", VENDOR, 2)
    ]


@pytest.mark.parametrize(
    ("header", "message"),
    [
        (None, "file is missing"),
        ("no provenance\n", "no vendored from header"),
        (f"# vendored from example/setup@{NEXT}\n", "records"),
    ],
)
@pytest.mark.xfail(strict=True, reason="Coupled files not yet checked")
def test_coupling_reports_missing_or_stale_provenance(
    checkout: Path, header: str | None, message: str
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING)
    if header is not None:
        _write(checkout, VENDOR, header)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [
        (f["rule"], f["action"], f["coupled_path"], f["sha"])
        for f in _findings(result)
    ] == [("PP004", "example/setup", VENDOR, FIRST)]
    text = " ".join(strip_ansi(_lint(checkout).output).split())
    assert message in text
    assert "re-copy" in text


@pytest.mark.xfail(strict=True, reason="Coupled files not yet checked")
def test_coupling_reports_every_disagreeing_sha(checkout: Path) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING)
    _write(checkout, VENDOR, f"# vendored from example/setup@{FIRST}\n")
    _write(checkout, TEST, (checkout / TEST).read_text().replace(FIRST, NEXT))

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert {f["sha"] for f in _findings(result) if f["rule"] == "PP004"} == {
        FIRST,
        NEXT,
    }


@pytest.mark.parametrize("suppress", [False, True])
@pytest.mark.xfail(strict=True, reason="Coupled files not yet checked")
def test_coupling_reports_uncalled_action(
    checkout: Path, suppress: bool
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING.replace("example/setup", "other/setup"))
    suffix = " pin-policy-ok -- kept for now" if suppress else ""
    _write(checkout, VENDOR, f"// vendored from other/setup@{NEXT}{suffix}\n")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == (0 if suppress else 9)
    assert [
        (f["rule"], f["sha"], f["suppressed"]) for f in _findings(result)
    ] == [("PP004", None, suppress)]


@pytest.mark.parametrize(
    ("policy", "reason"),
    [
        ("minimum: {}\n", "minimum"),
        ("minimums:\n  example/setup: v1.2\n", "v1.2"),
        ("couplings:\n  - action: example/setup\n", "path"),
        ("couplings: [\n", "expected"),
        (COUPLING.replace(VENDOR, "../setup.txt"), "repository-relative"),
    ],
)
@pytest.mark.xfail(strict=True, reason="Pin policy configuration not yet read")
def test_invalid_policy_is_a_verification_problem(
    checkout: Path, policy: str, reason: str
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, policy)

    for flags, code in [((), 0), (("--verify-pin-policy",), 9)]:
        result = _lint(checkout, "--format", "json", *flags)
        assert result.exit_code == code
        problems = json.loads(result.stdout)["pin_policy"]["problems"]
        assert len(problems) == 1
        assert POLICY in problems[0]
        assert reason in problems[0]


@pytest.mark.xfail(strict=True, reason="Per-repository policy not yet read")
def test_multi_repo_enforces_repository_local_minimums(checkout: Path) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, "minimums:\n  example/setup: v1.0.0\n")
    other = checkout.parent / "other"
    _write(other, COMPOSITE, (checkout / COMPOSITE).read_text())
    _write(other, POLICY, "minimums:\n  example/setup: v2.0.0\n")
    _git(other, "init", "-q")

    result = _lint(
        checkout.parent,
        "--multi-repo",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == 9
    repos = json.loads(result.stdout)["repositories"]
    assert [repo["exit_code"] for repo in repos] == [0, 9]
    assert [
        [f["minimum"] for f in repo["results"]["pin_policy"]["findings"]]
        for repo in repos
    ] == [[], ["v2.0.0"]]
