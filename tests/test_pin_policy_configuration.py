# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Check repository-local minimums and coupled files through the CLI."""

from __future__ import annotations

import json
import shutil
from typing import TYPE_CHECKING

import pytest

from gha_workflow_linter import cli
from gha_workflow_linter.models import CLIOptions, Config
from gha_workflow_linter.pin_policy_rules import _read_header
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


def test_nested_scan_uses_the_repository_policy_and_paths(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    composite = (checkout / COMPOSITE).read_text()
    _write(
        checkout,
        COMPOSITE,
        composite.replace("example/setup@", "example/setup/local@"),
    )
    _write(
        checkout,
        POLICY,
        "minimums:\n  example/setup/local: v2.0.0\n" + COUPLING,
    )
    _write(checkout, VENDOR, f"# vendored from example/setup@{NEXT}\n")

    result = _lint(
        (checkout / COMPOSITE).parent, "--format", "json", "--verify-pin-policy"
    )

    assert result.exit_code == 9
    assert [
        (f["rule"], f["path"], f["sha"], f.get("coupled_path"))
        for f in _findings(result)
    ] == [
        ("PP003", COMPOSITE, FIRST, None),
        ("PP004", VENDOR, FIRST, VENDOR),
    ]


def test_nested_pin_policy_scan_vets_linked_workflow(checkout: Path) -> None:
    target = checkout.parent / "linked-input.yaml"
    workflow = checkout / BUILD
    workflow.rename(target)
    workflow.symlink_to(target)

    options = CLIOptions(path=(checkout / COMPOSITE).parent)

    assert target.resolve() in cli._read_inputs(Config(), options)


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


@pytest.mark.parametrize(
    ("marker", "closing"),
    [
        ("#", ""),
        ("//", ""),
        ("--", ""),
        ("<!--", " -->"),
        ("<!--", "-->"),
        pytest.param("<!--", " --!>", marks=pytest.mark.xfail(strict=True)),
        pytest.param("<!--", "--!>", marks=pytest.mark.xfail(strict=True)),
    ],
)
def test_coupled_header_exempts_only_its_sha(
    checkout: Path, marker: str, closing: str
) -> None:
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING)
    _write(
        checkout,
        VENDOR,
        f"{marker} gha-workflow-linter: pin-policy-ok -- deliberate{closing}\n"
        f"{marker} vendored from example/setup@{FIRST.upper()}{closing}\n"
        f"{marker} Another copy: {FIRST}\n",
    )
    _git(checkout, "add", VENDOR)

    header = _read_header(
        checkout / VENDOR,
        "example/setup",
        lambda _text, _suffix: None,
    )
    assert header is not None
    assert header.suppression == "deliberate"

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["rule"], f["path"], f["line"]) for f in _findings(result)] == [
        ("PP002", VENDOR, 3)
    ]


@pytest.mark.parametrize(
    ("suffix", "source"),
    [
        ("txt", f"vendored from example/setup@{FIRST}\n"),
        ("py", 'DATA = """\n{header}\n"""\n'),
        ("sh", "cat <<'EOF'\n{header}\nEOF\n"),
        ("yaml", "data: |\n  {header}\n"),
    ],
)
def test_literal_header_neither_proves_provenance_nor_exempts_copy(
    checkout: Path, suffix: str, source: str
) -> None:
    vendor = f"vendor/setup.{suffix}"
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING.replace(VENDOR, vendor))
    header = f"# vendored from example/setup@{FIRST} pin-policy-ok"
    _write(checkout, vendor, source.format(header=header))
    _git(checkout, "add", vendor)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [
        (f["rule"], f["path"], f["suppressed"]) for f in _findings(result)
    ] == [
        ("PP002", vendor, False),
        ("PP004", POLICY, False),
    ]


def test_literal_directive_cannot_suppress_a_real_header(
    checkout: Path,
) -> None:
    vendor = "vendor/setup.py"
    _write(checkout, COPY, "")
    _write(checkout, POLICY, COUPLING.replace(VENDOR, vendor))
    _write(
        checkout,
        vendor,
        'DATA = """\n# gha-workflow-linter: pin-policy-ok -- literal data"""\n'
        f"# vendored from example/setup@{NEXT}\n",
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [
        (f["rule"], f["line"], f["suppressed"]) for f in _findings(result)
    ] == [("PP004", 3, False)]


def test_policy_matches_repo_casing_but_preserves_subpaths(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    build = (checkout / BUILD).read_text().replace("ex//", "Ex//")
    _write(
        checkout,
        BUILD,
        build.replace(
            "uses: example/setup@", "uses: Example/Setup/Init@"
        ).replace(
            "  compile:",
            f"      - uses: Example/Setup/init@{FIRST} # v1.0.0\n  compile:",
        ),
    )
    _write(
        checkout,
        POLICY,
        "minimums:\n  Example/Setup/Init: v2.0.0\n"
        "  ex/.github//allow_list.txt: v1.0.0\n"
        + COUPLING.replace("example/setup", "Example/Setup/Init"),
    )
    _write(checkout, VENDOR, f"# vendored from eXample/sEtup/Init@{FIRST}\n")
    _git(checkout, "add", VENDOR)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert sorted((f["rule"], f["action"]) for f in _findings(result)) == [
        ("PP003", "ex/.github//allow_list.txt"),
        ("PP003", "example/setup/Init"),
    ]


@pytest.mark.parametrize(
    ("header", "message"),
    [
        (None, "file is missing"),
        ("no provenance\n", "no vendored from header"),
        (f"# vendored from example/setup@{NEXT}\n", "records"),
    ],
)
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
        (
            "minimums:\n  example/setup: v1.0.0\n  Example/Setup: v2.0.0\n",
            "duplicate minimum",
        ),
        (
            "minimums:\n  example/setup: v2.0.0\n  example/setup: v1.0.0\n",
            "duplicate key 'example/setup'",
        ),
        (
            "minimums: {<<: {example/setup: v2.0.0, example/setup: v1.0.0}}\n",
            "duplicate key 'example/setup'",
        ),
        ("minimums: &floors {<<: *floors}\n", "recursive YAML merge"),
        ("couplings:\n  - action: example/setup\n", "path"),
        ("couplings: [\n", "expected"),
        (COUPLING.replace(VENDOR, "../setup.txt"), "repository-relative"),
    ],
)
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


def test_policy_merges_allow_local_overrides_and_reused_aliases(
    checkout: Path,
) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        POLICY,
        "minimums:\n"
        "  <<: [&floor {<<: {example/setup: v3.0.0},"
        " example/setup: v2.0.0}, *floor]\n"
        "  example/setup: v1.0.0\n",
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 0
    assert _findings(result) == []


@pytest.mark.parametrize("override", [False, True])
@pytest.mark.parametrize("path_first", [False, True])
def test_coupling_suppression_follows_the_effective_yaml_merge(
    checkout: Path, override: bool, path_first: bool
) -> None:
    _write(checkout, COPY, "")
    fields = [
        "action: example/setup # pin-policy-ok -- kept for now",
        f"path: {VENDOR}",
    ]
    if path_first:
        fields.reverse()
    inherited = f"<<:\n  couplings:\n    - {fields[0]}\n      {fields[1]}\n"
    _write(checkout, POLICY, inherited + (COUPLING if override else ""))

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == (9 if override else 0)
    assert [
        (f["rule"], f["path"], f["line"], f["suppressed"])
        for f in _findings(result)
    ] == [("PP004", POLICY, 6 if override else 3, not override)]


def test_overridden_coupling_field_does_not_suppress(checkout: Path) -> None:
    _write(checkout, COPY, "")
    _write(
        checkout,
        POLICY,
        "couplings:\n"
        f"  - path: {VENDOR}\n"
        "    <<:\n"
        "      action: example/old # pin-policy-ok -- old coupling\n"
        "    action: example/setup\n",
    )

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    assert [(f["rule"], f["suppressed"]) for f in _findings(result)] == [
        ("PP004", False)
    ]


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
