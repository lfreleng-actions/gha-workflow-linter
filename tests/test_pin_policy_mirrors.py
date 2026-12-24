# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Check reporting and byte-faithful remediation of declared pin mirrors."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

import pytest

from gha_workflow_linter import exit_codes
from tests.conftest import strip_ansi
from tests.test_pin_policy_cli import (
    ALLOW,
    BUILD,
    COPY,
    FIRST,
    NEXT,
    TEST,
    _findings,
    _git,
    _lint,
    _write,
)
from tests.test_pin_policy_cli import checkout as checkout
from tests.test_pre_commit_hooks import _run_hook

if TYPE_CHECKING:
    from pathlib import Path

POLICY = ".github/pin-policy.yaml"
EXAMPLE = "examples/mirrored.yml"
MIRRORS = "mirrors: ['examples/**/*.yaml', 'examples/**/*.yml']\n"
STEPS = "jobs:\n  caller:\n    steps:\n"

pytestmark = pytest.mark.parametrize("checkout", [True], indirect=True)


def test_report_expected_pin_for_each_lagging_reference(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    nested = "examples/nested/mirror.yaml"
    _write(
        checkout,
        nested,
        STEPS
        + f"      - uses: EXAMPLE/Setup@{FIRST} # v0.9.0\n"
        + f"      - uses: example/setup@{FIRST} # v1.0.0\n"
        + f"      - uses: other/setup@{NEXT} # v0.9.0\n"
        + "      - uses: example/setup@v1\n"
        + "      - uses: ./local\n"
        + f"      - uses: example/setup@{NEXT} # pin-policy-ok -- deliberate\n",
    )

    advisory = _lint(checkout)
    assert advisory.exit_code == 0
    text = strip_ansi(advisory.output)
    assert "PP005" in text
    assert f"{EXAMPLE}:12" in text
    assert FIRST in text

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")
    assert result.exit_code == 9
    assert [
        (
            f["rule"],
            f["path"],
            f["line"],
            f["expected_sha"],
            f["expected_comment"],
            f["suppressed"],
        )
        for f in _findings(result)
    ] == [
        ("PP005", EXAMPLE, 12, FIRST, "v1.0.0", False),
        ("PP005", nested, 4, FIRST, "v1.0.0", False),
        ("PP005", nested, 9, FIRST, "v1.0.0", True),
    ]


@pytest.mark.parametrize(
    "source",
    [
        "      - uses: # pin-policy-ok -- source directive\n"
        "          example/source@{sha} # v1.0.0\n",
        '      - uses: "example/source@{sha}\n          " # v1.0.0\n',
    ],
)
def test_fix_uses_source_value_comment(checkout: Path, source: str) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(checkout, BUILD, STEPS + source.format(sha=FIRST))
    matching = STEPS + f"      - uses: example/source@{FIRST} # v1.0.0\n"
    _write(checkout, EXAMPLE, matching)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert _findings(result) == []
    assert (checkout / EXAMPLE).read_text() == matching


@pytest.mark.parametrize("quote", ["'", '"'])
def test_quoted_mirror_uses_closing_line_comment(
    checkout: Path, quote: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    matching = (
        STEPS
        + f"      - uses: {quote}example/setup@{FIRST}\n"
        + f"          {quote} # v1.0.0\n"
    )
    _write(checkout, EXAMPLE, matching)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert _findings(result) == []
    assert (checkout / EXAMPLE).read_text() == matching


def test_fix_honors_inline_uses_key_directive(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    deliberate = (
        STEPS
        + "      - uses: # pin-policy-ok -- deliberate\n"
        + f"          example/setup@{NEXT} # v0.9.0\n"
    )
    _write(checkout, EXAMPLE, deliberate)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    [finding] = _findings(result)
    assert (finding["rule"], finding["suppressed"]) == ("PP005", True)
    assert (checkout / EXAMPLE).read_text() == deliberate


def _encoded(lines: list[str]) -> bytes:
    return "\r\n".join(lines).encode()


def test_fix_preserves_every_other_byte(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - uses: example/setup@{FIRST} # v1.0.0\n"
        + "        with:\n"
        + f"          config: 'ex//allow_list.txt@{ALLOW}'  # v2.0.0\n",
    )
    untouched = [
        "      - uses: example/setup@v1",
        f"      - uses: example/setup@{NEXT}  # pin-policy-ok -- deliberate",
        f"      - run: echo {NEXT}",
    ]
    mirror = checkout / EXAMPLE
    mirror.write_bytes(
        _encoded(
            [
                *STEPS.splitlines(),
                f"      - uses: 'example/setup@{NEXT}'  # v0.9.0",
                f'      - uses: "example/setup@{FIRST}" # v0.9.0'
                "  allow-list-pin-ok  -- preserve  spacing",
                "        with:",
                f'          config: "ex//allow_\\u006cist.txt@{NEXT}  # v1.0.0"'
                "  # outside comment",
                f"      - uses: example/setup@{FIRST}",
                *untouched,
            ]
        )
    )

    result = _lint(checkout, "--pin-policy", "fix")
    assert result.exit_code == 1
    assert EXAMPLE in strip_ansi(result.output)
    expected = _encoded(
        [
            *STEPS.splitlines(),
            f"      - uses: 'example/setup@{FIRST}'  # v1.0.0",
            f'      - uses: "example/setup@{FIRST}" # v1.0.0'
            "  allow-list-pin-ok  -- preserve  spacing",
            "        with:",
            f'          config: "ex//allow_\\u006cist.txt@{ALLOW}  # v2.0.0"'
            "  # outside comment",
            f"      - uses: example/setup@{FIRST}  # v1.0.0",
            *untouched,
        ]
    )
    assert mirror.read_bytes() == expected

    second = _lint(checkout, "--pin-policy", "fix", "--format", "json")
    assert second.exit_code == 0, second.output
    assert all(f["suppressed"] for f in _findings(second))
    assert mirror.read_bytes() == expected


def test_fix_leaves_other_rules_and_unmirrored_paths_alone(
    checkout: Path,
) -> None:
    vendor = "vendor/setup.txt"
    outside = "examples/not-mirrored.yaml"
    _write(
        checkout,
        POLICY,
        f"mirrors: [{EXAMPLE}]\n"
        "minimums:\n  example/setup: v2.0.0\n"
        f"couplings:\n  - action: example/setup\n    path: {vendor}\n",
    )
    _write(checkout, vendor, f"# vendored from example/setup@{NEXT}\n")
    original = (checkout / BUILD).read_text()
    _write(checkout, BUILD, original.replace(FIRST, NEXT))
    _write(checkout, outside, original)
    paths = (BUILD, TEST, COPY, vendor, outside, EXAMPLE)
    before = [(checkout / p).read_bytes() for p in paths]

    result = _lint(checkout, "--pin-policy", "fix", "--format", "json")

    assert result.exit_code == 0, result.output
    findings = _findings(result)
    assert {f["rule"] for f in findings} == {
        "PP001",
        "PP002",
        "PP003",
        "PP004",
        "PP005",
    }
    mirror = next(f for f in findings if f["rule"] == "PP005")
    assert mirror["path"] == EXAMPLE
    assert "PP001" in mirror["message"]
    assert "unfixable" in mirror["message"]
    assert [(checkout / p).read_bytes() for p in paths] == before


@pytest.mark.parametrize(
    ("body", "sha", "copy_line"),
    [
        ("      - uses: example/setup@{sha} # v1.0.0\n", FIRST, None),
        (
            "      - uses: >- # v1.0.0\n          example/setup@{sha}\n",
            FIRST,
            None,
        ),
        (
            "      - with:\n          config: >-\n"
            "            ex//allow_list.txt@{sha}\n",
            ALLOW,
            None,
        ),
        (
            '      - with:\n          config: "ex//allow_\\u006cist.txt@{sha}"\n',
            ALLOW,
            None,
        ),
        (
            '      - with:\n          config: "ex//allow_list.txt@\\x39{tail}'
            ' # pin-policy-ok -- copy @{sha}"\n',
            ALLOW,
            5,
        ),
        (
            "      - uses: >- # v1.0.0 example/setup@{sha}\n"
            "          example/setup@{sha}\n",
            FIRST,
            4,
        ),
        (
            "      - with:\n          config: |-"
            " # allow-list-pin-ok -- copy ex//allow_list.txt@{sha}\n"
            "            ex//allow_list.txt@{sha}\n",
            ALLOW,
            5,
        ),
    ],
)
def test_only_the_mirrored_sha_is_exempt_from_copy_checks(
    checkout: Path, body: str, sha: str, copy_line: int | None
) -> None:
    _write(checkout, POLICY, "mirrors: [callers/*.yml]\n")
    _write(checkout, COPY, "")
    path = "callers/example.yml"
    content = STEPS + body.format(sha=sha, tail=sha[1:])
    expected = [("PP002", path, copy_line)] if copy_line is not None else []
    _write(checkout, path, content + f"      - run: echo {sha}\n")
    _git(checkout, "add", path)

    result = _lint(checkout, "--format", "json")
    assert result.exit_code == 0, result.output
    assert [(f["rule"], f["path"], f["line"]) for f in _findings(result)] == [
        *expected,
        ("PP002", path, len(content.splitlines()) + 1),
    ]


def test_fix_honors_suppression_above_uses_key(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    suppressed = (
        "      # gha-workflow-linter: pin-policy-ok\n"
        f"      - uses:\n          example/setup@{NEXT} # v0.9.0\n"
        "      - uses:\n"
        "          # gha-workflow-linter: pin-policy-ok\n"
        f"          example/setup@{NEXT} # v0.9.0\n"
    )
    repair = f"      - uses:\n          example/setup@{NEXT} # v0.9.0\n"
    _write(checkout, EXAMPLE, STEPS + suppressed + repair)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.DEFECTS_FOUND, result.output
    assert [(f["rule"], f["suppressed"]) for f in _findings(result)] == [
        ("PP005", True),
        ("PP005", True),
    ]
    expected = repair.replace(NEXT, FIRST).replace("v0.9.0", "v1.0.0")
    assert (checkout / EXAMPLE).read_text() == STEPS + suppressed + expected


@pytest.mark.parametrize("version", ["v1.0.0", "v0.9.0"])
def test_fix_reports_aliases_using_the_updated_anchor(
    checkout: Path, version: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    anchor = f"      - uses: &setup example/setup@{NEXT} # v0.9.0\n"
    alias = f"      - uses: *setup # {version}\n"
    _write(checkout, EXAMPLE, STEPS + anchor + alias)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    expected = anchor.replace(NEXT, FIRST).replace("v0.9.0", "v1.0.0")
    assert (checkout / EXAMPLE).read_text() == STEPS + expected + alias
    if version == "v1.0.0":
        assert result.exit_code == exit_codes.DEFECTS_FOUND, result.output
        assert _findings(result) == []
    else:
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        [finding] = _findings(result)
        assert (finding["rule"], finding["line"], finding["sha"]) == (
            "PP005",
            5,
            FIRST,
        )


def test_fix_preserves_bom_on_first_line_allow_list_pin(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f'      - with: {{config: "ex//allow_list.txt@{ALLOW}"}} # v2.0.0\n',
    )
    original = (
        f'{{jobs: {{caller: {{steps: [{{with: {{config: "ex//allow_list.txt@{NEXT}"'
        "}}]}}}"
    )
    mirror = checkout / EXAMPLE
    mirror.write_bytes(original.encode("utf-8-sig"))

    result = _lint(checkout, "--pin-policy", "fix", "--format", "json")

    assert result.exit_code == 1, result.output
    expected = original.replace(NEXT, ALLOW) + "  # v2.0.0"
    assert mirror.read_bytes() == expected.encode("utf-8-sig")
    second = _lint(checkout, "--pin-policy", "fix", "--verify-pin-policy")
    assert second.exit_code == 0, second.output


def test_allow_list_mirror_folds_only_owner_and_repo_case(
    checkout: Path,
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - with: {{config: Ex/.GitHub//Dir/allow_list.txt@{ALLOW}}}"
        " # v2.0.0\n",
    )
    first = (
        f"      - with: {{config: ex/.github//Dir/allow_list.txt@{NEXT}}}"
        " # v1.0.0\n"
    )
    unrelated = (
        f"      - with: {{config: ex/.github//dir/allow_list.txt@{NEXT}}}"
        " # v1.0.0\n"
    )
    _write(checkout, EXAMPLE, STEPS + first + unrelated)

    report = _lint(checkout, "--format", "json", "--verify-pin-policy")
    assert report.exit_code == 9, report.output
    [finding] = _findings(report)
    assert (finding["rule"], finding["expected_sha"]) == ("PP005", ALLOW)

    result = _lint(checkout, "--pin-policy", "fix")
    assert result.exit_code == 1, result.output
    expected = first.replace(NEXT, ALLOW).replace("v1.0.0", "v2.0.0")
    assert (checkout / EXAMPLE).read_text() == STEPS + expected + unrelated


@pytest.mark.parametrize("version", ["v1.0.0", "v2.0.0"])
def test_fix_respects_matching_pin_sharing_a_yaml_comment(
    checkout: Path, version: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - uses: example/setup@{FIRST} # v1.0.0\n"
        + f"      - uses: other/setup@{ALLOW} # {version}\n",
    )
    original = (
        "jobs:\n  caller:\n"
        f"    steps: [{{uses: example/setup@{FIRST}}}, "
        f"{{uses: other/setup@{NEXT}}}] # v1.0.0\n"
    )
    _write(checkout, EXAMPLE, original)

    result = _lint(checkout, "--pin-policy", "fix", "--format", "json")

    if version == "v1.0.0":
        assert result.exit_code == 1, result.output
        assert _findings(result) == []
        assert (checkout / EXAMPLE).read_text() == original.replace(NEXT, ALLOW)
    else:
        assert result.exit_code == 0, result.output
        [finding] = _findings(result)
        assert finding["rule"] == "PP005"
        assert "shared YAML comment" in finding["message"]
        assert (checkout / EXAMPLE).read_text() == original


def test_fix_hook_repairs_and_verify_hook_enforces(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    assert _run_hook("gha-pin-policy", checkout) == exit_codes.PIN_POLICY_FOUND

    assert _run_hook("gha-pin-policy-fix", checkout) == exit_codes.DEFECTS_FOUND
    assert _run_hook("gha-pin-policy", checkout) == exit_codes.SUCCESS
    assert _run_hook("gha-pin-policy-fix", checkout) == exit_codes.SUCCESS


def test_fix_honors_outer_allow_list_pin_policy_directive(
    checkout: Path,
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    deliberate = (
        STEPS
        + "      - with:\n"
        + f'          config: "ex//allow_list.txt@{NEXT} # v0.9.0'
        ' allow-list-pin-ok" # pin-policy-ok -- deliberate\n'
    )
    _write(checkout, EXAMPLE, deliberate)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    [finding] = _findings(result)
    assert (finding["rule"], finding["suppressed"]) == ("PP005", True)
    assert (checkout / EXAMPLE).read_bytes() == deliberate.encode()


@pytest.mark.parametrize(
    ("source", "mirror", "version"),
    [
        ('"{pin}" # v1.0.0', '"{pin}\n          " # {version}', "v1.0.0"),
        ("'{pin}\n          ' # v1.0.0", '"{pin}" # {version}', "v1.0.0"),
        ('"{pin}" # v1.0.0', '"{pin}\n          " # {version}', "v0.9.0"),
    ],
)
def test_allow_list_mirrors_use_closing_line_version(
    checkout: Path, source: str, mirror: str, version: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    config = STEPS + "      - with:\n          config: "
    pin = f"ex//allow_list.txt@{ALLOW}"
    _write(checkout, BUILD, config + source.format(pin=pin) + "\n")
    original = config + mirror.format(pin=pin, version=version) + "\n"
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    findings = _findings(result)
    if version == "v1.0.0":
        assert result.exit_code == exit_codes.SUCCESS, result.output
        assert findings == []
    else:
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        [finding] = findings
        assert (finding["rule"], finding["comment"]) == ("PP005", version)
        assert finding["expected_comment"] == "v1.0.0"
        assert "unfixable" in finding["message"]
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


def test_duplicate_fix_line_does_not_apply_partial_plan(
    checkout: Path,
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    duplicate = "examples/two-pins.yaml"
    _write(
        checkout,
        duplicate,
        STEPS
        + f"      - {{uses: example/setup@{NEXT}, with: "
        + f"{{config: 'ex//allow_list.txt@{NEXT} # v0.9.0'}}}}\n",
    )
    saved = [(checkout / p).read_bytes() for p in (EXAMPLE, duplicate)]

    result = _lint(checkout, "--pin-policy", "fix", "--format", "json")

    assert result.exit_code == 1
    [problem] = json.loads(result.stdout)["pin_policy"]["problems"]
    assert "claim line 4" in problem
    assert [(checkout / p).read_bytes() for p in (EXAMPLE, duplicate)] == saved


@pytest.mark.parametrize("pattern", ["../outside/*.yaml", "/root/**", ""])
def test_invalid_mirror_pattern_is_a_policy_problem(
    checkout: Path, pattern: str
) -> None:
    _write(checkout, POLICY, f"mirrors: [{pattern!r}]\n")

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == 9
    [problem] = json.loads(result.stdout)["pin_policy"]["problems"]
    assert "mirrors" in problem
    assert "repository-relative" in problem


@pytest.mark.parametrize("multiline_is_source", [False, True])
def test_allow_list_version_follows_flow_mapping_sibling(
    checkout: Path, multiline_is_source: bool
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    pin = f"ex//allow_list.txt@{ALLOW}"
    single = STEPS + f"      - with: {{config: '{pin}'}} # v1.0.0\n"
    multiline = (
        STEPS + f'      - with: {{config: "{pin}\n'
        '          ", other: "text # not a comment"} # v1.0.0\n'
    )
    source, mirror = single, multiline
    if multiline_is_source:
        source, mirror = mirror, source
    _write(checkout, BUILD, source)
    _write(checkout, EXAMPLE, mirror)

    result = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert _findings(result) == []


def test_fix_does_not_append_inside_a_following_scalar(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - uses: example/setup@{FIRST} # v1.0.0\n"
        + f"        with: {{config: 'ex//allow_list.txt@{ALLOW}'}} # v2.0.0\n",
    )
    mirror = (
        "jobs: {caller: {steps: [\n"
        f'  {{uses: example/setup@{FIRST}}}, {{run: "echo hello\n'
        '    world"},\n'
        f'  {{with: {{config: "ex//allow_list.txt@{ALLOW}", other: "first\n'
        '    second"}}]}}\n'
    )
    _write(checkout, EXAMPLE, mirror)

    for _ in range(2):
        result = _lint(
            checkout,
            "--pin-policy",
            "fix",
            "--format",
            "json",
            "--verify-pin-policy",
        )
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        findings = _findings(result)
        assert [(f["rule"], f["line"]) for f in findings] == [
            ("PP005", 2),
            ("PP005", 4),
        ]
        assert all("unfixable" in f["message"] for f in findings)
        assert (checkout / EXAMPLE).read_bytes() == mirror.encode()


def test_copy_check_exempts_sha_after_quoted_line_continuation(
    checkout: Path,
) -> None:
    _write(checkout, POLICY, "mirrors: [callers/*.yml]\n")
    _write(checkout, COPY, "")
    path = "callers/example.yml"
    _write(
        checkout,
        path,
        STEPS
        + '      - uses: "example/setup@\\\n'
        + f'          {FIRST}" # v1.0.0\n'
        + f"      - run: echo {FIRST}\n",
    )
    _git(checkout, "add", path)

    result = _lint(checkout, "--format", "json")

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert [(f["rule"], f["path"], f["line"]) for f in _findings(result)] == [
        ("PP002", path, 6),
    ]


@pytest.mark.parametrize(
    "properties", ["", "&pin # v0.8.0\n            !!str "]
)
def test_allow_list_block_header_versions_are_only_used_for_mirrors(
    checkout: Path, properties: str
) -> None:
    _write(
        checkout,
        POLICY,
        MIRRORS + "minimums:\n  ex/.github//allow_list.txt: v2.0.0\n",
    )
    _write(checkout, COPY, "")
    config = STEPS + "      - with:\n          config: "
    pin = f"ex//allow_list.txt@{ALLOW}"
    source = config + f"{properties}>- # v2.0.0\n            {pin}\n"
    _write(checkout, BUILD, source)
    matching = config + f"'{pin}' # v2.0.0\n"
    _write(checkout, EXAMPLE, matching)
    literal = "examples/block.yml"
    lagging = config + f"{properties}|- # v1.0.0\n            {pin}\n"
    _write(checkout, literal, lagging)

    result = _lint(checkout, "--pin-policy", "fix", "--format", "json")

    assert result.exit_code == exit_codes.SUCCESS, result.output
    findings = _findings(result)
    assert [(f["rule"], f["path"], f["comment"]) for f in findings] == [
        ("PP003", BUILD, None),
        ("PP005", literal, "v1.0.0"),
    ]
    assert findings[1]["expected_comment"] == "v2.0.0"
    assert "unfixable" in findings[1]["message"]
    assert (checkout / EXAMPLE).read_bytes() == matching.encode()
    assert (checkout / literal).read_bytes() == lagging.encode()


def test_fix_preserves_comment_shared_with_multiline_allow_list_pin(
    checkout: Path,
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - uses: example/source@{FIRST} # v2.0.0\n"
        + f"      - with: {{config: 'ex//allow_list.txt@{ALLOW}'}} # v1.0.0\n",
    )
    original = (
        STEPS
        + f'      - {{with: {{config: "ex//allow_list.txt@{ALLOW}\n'
        + f'          "}}, uses: example/source@{NEXT}}} # v1.0.0\n'
    )
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
    [finding] = _findings(result)
    assert (finding["rule"], finding["action"]) == ("PP005", "example/source")
    assert "shared YAML comment" in finding["message"]
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize(
    "flow_step",
    [
        '{{config: "{pin}", other: "text # pin-policy-ok -- ordinary text"}}',
        '{{other: "text\n'
        '          # gha-workflow-linter: pin-policy-ok -- ordinary text",\n'
        '          config: "{pin}"}}',
    ],
)
def test_allow_list_mirror_ignores_sibling_directive_text(
    checkout: Path, flow_step: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(checkout, BUILD, STEPS + f"      - with: {{config: 'ex@{ALLOW}'}}\n")
    original = (
        STEPS + "      - with: " + flow_step.format(pin=f"ex@{NEXT}") + "\n"
    )
    _write(checkout, EXAMPLE, original)

    report = _lint(checkout, "--format", "json", "--verify-pin-policy")

    assert report.exit_code == exit_codes.PIN_POLICY_FOUND, report.output
    [finding] = _findings(report)
    assert (finding["rule"], finding["suppressed"]) == ("PP005", False)

    fix = _lint(checkout, "--pin-policy", "fix", "--verify-pin-policy")

    assert fix.exit_code == exit_codes.DEFECTS_FOUND, fix.output
    assert (checkout / EXAMPLE).read_bytes() == original.replace(
        NEXT, ALLOW
    ).encode()
    second = _lint(checkout, "--pin-policy", "fix", "--verify-pin-policy")
    assert second.exit_code == exit_codes.SUCCESS, second.output


def test_fix_does_not_expose_outer_allow_list_version(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(checkout, BUILD, STEPS + f"      - with: {{config: 'ex@{ALLOW}'}}\n")
    original = (
        STEPS + f"      - with: {{config: 'ex@{ALLOW} # v1.0.0', "
        'other: "text # allow-list-pin-ok -- ordinary text"} # v2.0.0\n'
    )
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
    assert (checkout / EXAMPLE).read_bytes() == original.encode()
    [finding] = _findings(result)
    assert finding["rule"] == "PP005"
    assert "would expose an outer version" in finding["message"]


@pytest.mark.parametrize(
    ("separator", "fixable"),
    [(r" \u0023", False), (r"\t#", True)],
)
def test_fix_checks_the_effective_allow_list_comment_marker(
    checkout: Path, separator: str, fixable: bool
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS + f"      - with: {{config: 'ex@{ALLOW}'}} # v1.0.0\n",
    )
    original = (
        STEPS
        + f'      - with: {{config: "ex@{ALLOW}{separator} v0.9.0 # v0.9.0"}}\n'
    )
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    if fixable:
        assert result.exit_code == exit_codes.DEFECTS_FOUND, result.output
        assert (checkout / EXAMPLE).read_bytes() == original.replace(
            "v0.9.0", "v1.0.0", 1
        ).encode()
        second = _lint(checkout, "--pin-policy", "fix", "--verify-pin-policy")
        assert second.exit_code == exit_codes.SUCCESS, second.output
    else:
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        [finding] = _findings(result)
        assert (finding["rule"], finding["expected_comment"]) == (
            "PP005",
            "v1.0.0",
        )
        assert finding["message"].startswith("unfixable:")
        assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize(
    ("neighbor", "fixable"),
    [
        pytest.param("*setup", True, id="alias"),
        pytest.param(
            rf'"example/setup@\x61{NEXT[1:]}"', False, id="escaped-sha"
        ),
    ],
)
def test_fix_shared_comment_with_anchor_and_noneditable_pin(
    checkout: Path, neighbor: str, fixable: bool
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    original = (
        "jobs:\n  caller:\n"
        f"    steps: [{{uses: &setup example/setup@{NEXT}}}, "
        f"{{uses: {neighbor}}}] # v0.9.0\n"
    )
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    mirror = checkout / EXAMPLE
    if fixable:
        assert result.exit_code == exit_codes.DEFECTS_FOUND, result.output
        assert _findings(result) == []
        expected = original.replace(NEXT, FIRST).replace("v0.9.0", "v1.0.0")
        assert mirror.read_bytes() == expected.encode()
        second = _lint(checkout, "--pin-policy", "fix", "--verify-pin-policy")
        assert second.exit_code == exit_codes.SUCCESS, second.output
    else:
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        assert mirror.read_bytes() == original.encode()
        assert any(
            "shared YAML comment" in finding["message"]
            for finding in _findings(result)
        )


@pytest.mark.parametrize(
    "config",
    [
        "          config: # pin-policy-ok -- deliberate\n",
        "          # gha-workflow-linter: pin-policy-ok -- deliberate\n"
        "          config:\n",
    ],
)
def test_fix_honors_allow_list_mapping_key_directive(
    checkout: Path, config: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    original = STEPS + "      - with:\n" + config + f'            "ex@{NEXT}"\n'
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    [finding] = _findings(result)
    assert (finding["rule"], finding["suppressed"]) == ("PP005", True)
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize("suppressed", [False, True])
def test_fix_preserves_sha_shared_with_allow_list_alias(
    checkout: Path, suppressed: bool
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    config_sha = FIRST if suppressed else NEXT
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - uses: example/setup@{FIRST} # v1.0.0\n"
        + f"        with: {{config: 'example/setup@{config_sha}'}} # v1.0.0\n",
    )
    original = (
        STEPS
        + f"      - uses: &pin example/setup@{NEXT} # v1.0.0\n"
        + "        with:\n"
        + "          config: *pin"
        + (" # pin-policy-ok -- deliberate" if suppressed else "")
        + "\n"
    )
    _write(checkout, EXAMPLE, original)

    for _ in range(2):
        result = _lint(
            checkout,
            "--pin-policy",
            "fix",
            "--format",
            "json",
            "--verify-pin-policy",
        )
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        actionable = [f for f in _findings(result) if not f["suppressed"]]
        [finding] = actionable
        assert (finding["rule"], finding["action"]) == (
            "PP005",
            "example/setup",
        )
        assert "shared YAML scalar needs different SHAs" in finding["message"]
        assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize("quote", ["", "'"])
def test_copy_check_skips_scalar_property_comments(
    checkout: Path, quote: str
) -> None:
    _write(checkout, POLICY, "mirrors: [callers/*.yml]\n")
    _write(checkout, COPY, "")
    path = "callers/example.yml"
    _write(
        checkout,
        path,
        STEPS
        + f"      - uses: &setup # copy example/setup@{FIRST}\n"
        + f"          !!str # duplicate example/setup@{FIRST}\n"
        + f"          {quote}example/setup@{FIRST}{quote} # v1.0.0\n",
    )
    _git(checkout, "add", path)

    result = _lint(checkout, "--format", "json")

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert [
        (f["rule"], f["path"], f["line"])
        for f in _findings(result)
        if f["rule"] == "PP002"
    ] == [("PP002", path, 4), ("PP002", path, 5)]


@pytest.mark.parametrize(
    "first, second",
    [
        (
            f"          config: &pin 'ex//allow_list.txt@{NEXT}' # v2.0.0\n",
            "          config: *pin # pin-policy-ok -- deliberate\n",
        ),
        (
            "          config: # pin-policy-ok -- deliberate\n"
            f"            &pin 'ex//allow_list.txt@{NEXT}' # v2.0.0\n",
            "          config: *pin\n",
        ),
        (
            f"          config: &pin 'ex//allow_list.txt@{NEXT}'"
            " # v2.0.0 pin-policy-ok -- deliberate\n",
            "          config: *pin\n",
        ),
        (
            "          # gha-workflow-linter: pin-policy-ok -- deliberate\n"
            f"          config: &pin 'ex//allow_list.txt@{NEXT}' # v2.0.0\n",
            "          config: *pin\n",
        ),
    ],
)
def test_alias_directive_does_not_hide_unsuppressed_consumer(
    checkout: Path, first: str, second: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    original = STEPS + "      - with:\n" + first + "      - with:\n" + second
    _write(checkout, EXAMPLE, original)

    for flags in ((), ("--pin-policy", "fix")):
        result = _lint(
            checkout, *flags, "--format", "json", "--verify-pin-policy"
        )
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        [finding] = _findings(result)
        assert (finding["rule"], finding["suppressed"]) == ("PP005", False)
        assert "shared YAML scalar has a suppressed alias" in finding["message"]
        assert (checkout / EXAMPLE).read_bytes() == original.encode()


def test_in_scalar_directive_suppresses_every_alias(checkout: Path) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    original = (
        STEPS
        + "      - with:\n"
        + f"          config: &pin 'ex//allow_list.txt@{NEXT}"
        + " # v2.0.0 pin-policy-ok -- shared' # pin-policy-ok -- anchor only\n"
        + "      - with: {config: *pin}\n"
    )
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    [finding] = _findings(result)
    assert (finding["rule"], finding["suppressed"]) == ("PP005", True)
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize(
    "mirror, expected, message",
    [
        (f"# v1.0.0\n          example/setup@{FIRST}", None, None),
        (
            f"# v1.0.0\n          example/setup@{NEXT}",
            f"# v1.0.0\n          example/setup@{FIRST}",
            None,
        ),
        (
            f"# v0.9.0\n          example/setup@{FIRST}",
            None,
            "unfixable: version comment is on the uses: key line",
        ),
    ],
)
def test_mirror_reads_uses_key_line_version(
    checkout: Path, mirror: str, expected: str | None, message: str | None
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    original = STEPS + f"      - uses: {mirror}\n"
    _write(checkout, EXAMPLE, original)
    fixed = (
        original if expected is None else STEPS + f"      - uses: {expected}\n"
    )

    for run in range(2):
        result = _lint(
            checkout,
            "--pin-policy",
            "fix",
            "--format",
            "json",
            "--verify-pin-policy",
        )
        if message is not None:
            assert result.exit_code == exit_codes.PIN_POLICY_FOUND
            [finding] = _findings(result)
            assert (finding["rule"], finding["message"]) == ("PP005", message)
        elif run == 0 and expected is not None:
            assert result.exit_code == exit_codes.DEFECTS_FOUND, result.output
        else:
            assert result.exit_code == exit_codes.SUCCESS, result.output
            assert _findings(result) == []
        assert (checkout / EXAMPLE).read_text() == fixed


@pytest.mark.parametrize(
    "neighbor_line, key_comment",
    [("key", " # v1.0.0"), ("value", " # v1.0.0"), ("key", "")],
)
def test_fix_preserves_inherited_uses_comment(
    checkout: Path, neighbor_line: str, key_comment: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - uses: example/inherited@{FIRST}{key_comment}\n"
        + f"      - uses: example/other@{FIRST} # v2.0.0\n",
    )
    split = f"{{uses:{key_comment}\n      example/inherited@{FIRST}}}"
    neighbor = f"{{uses: example/other@{FIRST}}}"
    steps = (
        f"{neighbor}, {split}"
        if neighbor_line == "key"
        else f"{split}, {neighbor}"
    )
    original = f"jobs:\n  caller:\n    steps: [{steps}]\n"
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
    [finding] = _findings(result)
    assert (finding["rule"], finding["action"]) == ("PP005", "example/other")
    assert "shared YAML comment needs different versions" in finding["message"]
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize("as_source", [False, True])
@pytest.mark.parametrize(
    "value",
    [
        "example/setup@{sha} # v1.0.0",
        ">- # v1.0.0\n          example/setup@{sha}",
    ],
)
def test_anchored_uses_reads_value_version(
    checkout: Path, as_source: bool, value: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    anchored = (
        STEPS
        + "      - uses: &setup # v0.9.0\n"
        + f"          {value.format(sha=FIRST)}\n"
    )
    ordinary = STEPS + f"      - uses: example/setup@{FIRST} # v1.0.0\n"
    mirror = ordinary if as_source else anchored
    _write(checkout, BUILD, anchored if as_source else ordinary)
    _write(checkout, EXAMPLE, mirror)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert _findings(result) == []
    assert (checkout / EXAMPLE).read_bytes() == mirror.encode()


@pytest.mark.parametrize("separator", [" ", "\n            "])
def test_allow_list_mirror_reports_alias_version(
    checkout: Path, separator: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    source = STEPS + f"      - with: {{config: 'ex@{ALLOW}'}} # v1.0.0\n"
    _write(checkout, BUILD, source)
    original = (
        STEPS
        + f"      - with: {{config: &pin 'ex@{ALLOW}'}} # v1.0.0\n"
        + f"      - with:\n          config:{separator}*pin # v0.9.0\n"
    )
    _write(checkout, EXAMPLE, original)

    for flags in ((), ("--pin-policy", "fix")):
        result = _lint(
            checkout, *flags, "--format", "json", "--verify-pin-policy"
        )
        assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
        [finding] = _findings(result)
        assert finding["rule"] == "PP005"
        assert finding["line"] == len(original.splitlines())
        assert finding["comment"] == "v0.9.0"
        assert finding["expected_comment"] == "v1.0.0"
        assert (
            finding["message"]
            == "unfixable: version comment is on a YAML alias"
        )
        assert (checkout / EXAMPLE).read_bytes() == original.encode()


def test_allow_list_source_alias_disagreement_blocks_fix(
    checkout: Path,
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(
        checkout,
        BUILD,
        STEPS
        + f"      - with: {{config: &pin 'ex@{ALLOW}'}} # v1.0.0\n"
        + "      - with: {config: *pin} # v0.9.0\n",
    )
    original = STEPS + f"      - with: {{config: 'ex@{NEXT}'}} # v0.8.0\n"
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
    [finding] = _findings(result)
    assert finding["rule"] == "PP005"
    assert finding["message"] == "unfixable: source version comments disagree"
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize(
    "pin",
    [
        f"      - uses: &setup {{directive}}\n          example/setup@{NEXT}"
        " # v0.9.0\n",
        f"      - with:\n          config: &pin {{directive}}\n"
        f"            'ex@{NEXT}' # v0.9.0\n",
    ],
)
def test_scalar_property_line_directive_suppresses_pin(
    checkout: Path, pin: str
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    _write(checkout, BUILD, STEPS + f"      - with: {{config: 'ex@{FIRST}'}}\n")
    directive = "# pin-policy-ok -- deliberate"
    original = STEPS + pin.format(directive=directive)
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert result.exit_code == exit_codes.SUCCESS, result.output
    assert [(f["rule"], f["suppressed"]) for f in _findings(result)] == [
        ("PP005", True)
    ]
    assert (checkout / EXAMPLE).read_bytes() == original.encode()


@pytest.mark.parametrize("suppressed", [False, True])
def test_alias_below_uses_key_reads_its_own_comment(
    checkout: Path, suppressed: bool
) -> None:
    _write(checkout, POLICY, MIRRORS)
    _write(checkout, COPY, "")
    anchor = f"      - uses: &setup example/setup@{NEXT} # v0.9.0\n"
    if suppressed:
        comment = "# v0.9.0 pin-policy-ok"
    else:
        anchor = anchor.replace(NEXT, FIRST).replace("v0.9.0", "v1.0.0")
        comment = "# v1.0.0"
    original = STEPS + anchor + f"      - uses:\n          *setup {comment}\n"
    _write(checkout, EXAMPLE, original)

    result = _lint(
        checkout,
        "--pin-policy",
        "fix",
        "--format",
        "json",
        "--verify-pin-policy",
    )

    assert (checkout / EXAMPLE).read_bytes() == original.encode()
    findings = [(f["rule"], f["suppressed"]) for f in _findings(result)]
    if not suppressed:
        assert result.exit_code == exit_codes.SUCCESS, result.output
        assert findings == []
        return
    assert result.exit_code == exit_codes.PIN_POLICY_FOUND, result.output
    assert findings == [("PP005", False), ("PP005", True)]
    [anchor_finding, _] = _findings(result)
    assert (
        anchor_finding["message"]
        == "unfixable: shared YAML scalar needs different SHAs"
    )


def test_fix_warns_when_incomplete_scan_blocks_repairs(
    checkout: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("GITHUB_REPOSITORY_OWNER", raising=False)
    _write(checkout, POLICY, MIRRORS)
    _write(
        checkout, TEST, STEPS + f"      - with:\n          config: '@{ALLOW}'\n"
    )
    mirror = checkout / EXAMPLE
    before = mirror.read_bytes()

    result = _lint(checkout, "--pin-policy", "fix")

    assert result.exit_code == exit_codes.RUNTIME_ERROR, result.output
    assert "PP005" in result.stdout
    assert mirror.read_bytes() == before
    warnings = " ".join(strip_ansi(result.stderr).split())
    assert "--allow-list-org" in warnings
    assert "skipped mirror repairs because the scan was incomplete" in warnings
