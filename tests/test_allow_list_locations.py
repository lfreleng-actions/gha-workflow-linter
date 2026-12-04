# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Tests for allow-list pins in action files and step-level blocks.

Design section 5.1 locations 5 to 9: a composite action's steps and
input defaults, a step's ``env`` and its inputs other than ``config``,
and ``workflow_dispatch`` input defaults. Line numbers are 1-based and
columns 0-based, matching :class:`AllowListPin`.
"""

from __future__ import annotations

from pathlib import Path
import shutil
from unittest import mock

import pytest

from gha_workflow_linter import exit_codes
from gha_workflow_linter.allow_list_check import classify_pins
from gha_workflow_linter.allow_list_fix import apply_fixes
from gha_workflow_linter.allow_list_resolver import AllowListResolver
from gha_workflow_linter.allow_list_scanner import (
    AllowListPin,
    AllowListScanner,
    UnpinnedOptIn,
)
from gha_workflow_linter.cache import ValidationCache
from gha_workflow_linter.cli import RunOutcome, _run_one_repository
from gha_workflow_linter.latest_release import LatestRelease
from gha_workflow_linter.models import CacheConfig, CLIOptions, Config

FIXTURES = Path(__file__).parent / "fixtures" / "allow_list"

WORKFLOW_ORG = "lfreleng-actions"
HOST_REPO = f"{WORKFLOW_ORG}/.github"

ACTION = "composite_action.yaml"
WORKFLOW = "step_locations.yaml"

SHA_V0_1_1 = "18d9c4446bea555d0783e850f6d295f844fe8f67"
SHA_V0_5_1 = "8f4f0cf83e6a015957e83261ed379fd811fc060e"
SHA_V0_12_2 = "bf6642f68d58c1b81bbe993e676d6cc339ac3654"

TARGET = LatestRelease(tag="v0.12.2", commit_sha=SHA_V0_12_2)


@pytest.fixture
def scanner() -> AllowListScanner:
    """Return a scanner with default configuration and patterns."""
    return AllowListScanner(Config(), WORKFLOW_ORG)


def pins_by_path(
    scanner: AllowListScanner, path: Path
) -> dict[str, AllowListPin]:
    """Scan one file and key its pins by dotted key path.

    Args:
        scanner: The scanner under test.
        path: File to scan.

    Returns:
        Dotted key path to pin, in document order.
    """
    return {".".join(pin.key_path): pin for pin in scanner.scan_file(path)}


class TestNewLocations:
    """Each new location yields its pin, anchored exactly."""

    @pytest.mark.xfail(strict=True)
    @pytest.mark.parametrize(
        ("fixture", "key_path", "line", "column", "ref"),
        [
            (
                ACTION,
                "runs.steps.0.with.config",
                30,
                16,
                SHA_V0_1_1,
            ),
            (
                ACTION,
                "inputs.harden_runner_allowlist.default",
                17,
                13,
                SHA_V0_5_1,
            ),
            (
                ACTION,
                "runs.steps.1.env.HARDEN_RUNNER_ALLOWLIST",
                37,
                33,
                SHA_V0_1_1,
            ),
            (
                ACTION,
                "runs.steps.0.with.supplemental_config",
                31,
                29,
                SHA_V0_1_1,
            ),
            (
                WORKFLOW,
                "jobs.build.steps.0.env.HARDEN_RUNNER_ALLOWLIST",
                37,
                35,
                SHA_V0_1_1,
            ),
            (
                WORKFLOW,
                "jobs.build.steps.0.with.supplemental_config",
                41,
                31,
                SHA_V0_5_1,
            ),
            (
                WORKFLOW,
                "on.workflow_dispatch.inputs.harden_runner_allowlist.default",
                17,
                17,
                SHA_V0_5_1,
            ),
        ],
    )
    def test_pin_is_found_and_anchored(
        self,
        scanner: AllowListScanner,
        fixture: str,
        key_path: str,
        line: int,
        column: int,
        ref: str,
    ) -> None:
        """The pin carries its key path, line, column and ref."""
        pin = pins_by_path(scanner, FIXTURES / fixture)[key_path]

        assert (pin.line_number, pin.column) == (line, column)
        assert pin.spec.ref == ref

    @pytest.mark.xfail(strict=True)
    @pytest.mark.parametrize(
        ("fixture", "expected"),
        [
            (
                ACTION,
                [
                    "inputs.harden_runner_allowlist.default",
                    "runs.steps.0.with.config",
                    "runs.steps.0.with.supplemental_config",
                    "runs.steps.1.env.HARDEN_RUNNER_ALLOWLIST",
                ],
            ),
            (
                WORKFLOW,
                [
                    "on.workflow_dispatch.inputs.harden_runner_allowlist"
                    ".default",
                    "on.workflow_dispatch.inputs"
                    ".harden_runner_supplemental_allowlist.default",
                    "jobs.build.steps.0.env.HARDEN_RUNNER_ALLOWLIST",
                    "jobs.build.steps.0.with.supplemental_config",
                    "jobs.build.steps.1.with"
                    ".harden_runner_supplemental_allowlist",
                ],
            ),
        ],
    )
    def test_only_recognised_values_are_pins(
        self, scanner: AllowListScanner, fixture: str, expected: list[str]
    ) -> None:
        """Unrecognised keys and expressions beside each pin are skipped.

        Each fixture puts a spec-shaped value under an unrecognised key
        and an expression under a recognised one next to every pin.
        """
        assert list(pins_by_path(scanner, FIXTURES / fixture)) == expected


class TestSkipped:
    """Values at the new locations that are not pins."""

    @pytest.mark.parametrize(
        ("fixture", "key_path"),
        [
            (ACTION, "inputs.build_config.default"),
            (ACTION, "runs.steps.0.with.audit_config"),
            (ACTION, "runs.steps.1.env.BUILD_CONFIG"),
            (WORKFLOW, "on.workflow_dispatch.inputs.build_config.default"),
            (WORKFLOW, "jobs.build.steps.0.env.BUILD_CONFIG"),
            (WORKFLOW, "jobs.build.steps.0.with.audit_config"),
        ],
    )
    def test_unrecognised_key_is_not_a_pin(
        self, scanner: AllowListScanner, fixture: str, key_path: str
    ) -> None:
        """A parsable value under an unrecognised key is skipped."""
        assert key_path not in pins_by_path(scanner, FIXTURES / fixture)

    @pytest.mark.parametrize(
        ("fixture", "key_path"),
        [
            (ACTION, "inputs.audit_allowlist.default"),
            (ACTION, "runs.steps.0.with.allow_list"),
            (ACTION, "runs.steps.1.env.ALLOW_LIST"),
            (WORKFLOW, "on.workflow_dispatch.inputs.audit_allowlist.default"),
            (WORKFLOW, "jobs.build.steps.0.env.ALLOW_LIST"),
            (WORKFLOW, "jobs.build.steps.0.with.allow_list"),
        ],
    )
    def test_expression_is_not_a_pin(
        self, scanner: AllowListScanner, fixture: str, key_path: str
    ) -> None:
        """A GitHub expression under a recognised key is skipped."""
        assert key_path not in pins_by_path(scanner, FIXTURES / fixture)

    @pytest.mark.xfail(strict=True)
    def test_action_step_config_needs_a_mark_of_intent(
        self, scanner: AllowListScanner, tmp_path: Path
    ) -> None:
        """Location 5 applies location 1's rule to an unrelated input."""
        path = tmp_path / "action.yaml"
        path.write_text(
            "---\n"
            "runs:\n"
            "  using: composite\n"
            "  steps:\n"
            "    - uses: some-org/linter-action@x\n"
            "      with:\n"
            "        config: config-sample/patterns.yaml\n"
            "    - uses: lfreleng-actions/harden-runner-block-action@x\n"
            "      with:\n"
            f"        config: '@{SHA_V0_1_1}'  # v0.1.1\n",
            encoding="utf-8",
        )

        assert list(pins_by_path(scanner, path)) == ["runs.steps.1.with.config"]

    def test_top_level_inputs_without_runs_are_not_read(
        self, scanner: AllowListScanner, tmp_path: Path
    ) -> None:
        """Only a document with a ``runs`` mapping is an action."""
        path = tmp_path / "action.yaml"
        path.write_text(
            "---\n"
            "inputs:\n"
            "  harden_runner_allowlist:\n"
            f"    default: '@{SHA_V0_1_1}'  # v0.1.1\n"
            "runs: docker://alpine\n",
            encoding="utf-8",
        )

        assert scanner.scan_file(path) == []


class TestPairedFlags:
    """The unpinned flag is read beside each new reference location."""

    @pytest.mark.xfail(strict=True)
    def test_step_with_and_dispatch_input_flags(
        self, scanner: AllowListScanner
    ) -> None:
        """Locations 8 and 9 read the flag as locations 3 and 2 do."""
        pins = pins_by_path(scanner, FIXTURES / WORKFLOW)
        supplemental = "harden_runner_supplemental_allowlist"

        assert {path: pin.unpinned_opt_in for path, pin in pins.items()} == {
            "on.workflow_dispatch.inputs.harden_runner_allowlist.default": (
                UnpinnedOptIn.NONE
            ),
            f"on.workflow_dispatch.inputs.{supplemental}.default": (
                UnpinnedOptIn.LITERAL
            ),
            "jobs.build.steps.0.env.HARDEN_RUNNER_ALLOWLIST": (
                UnpinnedOptIn.NONE
            ),
            "jobs.build.steps.0.with.supplemental_config": UnpinnedOptIn.NONE,
            f"jobs.build.steps.1.with.{supplemental}": UnpinnedOptIn.LITERAL,
        }

    @pytest.mark.xfail(strict=True)
    def test_action_input_default_flag(
        self, scanner: AllowListScanner, tmp_path: Path
    ) -> None:
        """Location 6 reads the paired input's ``default``."""
        path = tmp_path / "action.yaml"
        path.write_text(
            "---\n"
            "inputs:\n"
            "  harden_runner_supplemental_allowlist:\n"
            "    default: 'lfreleng-actions//'\n"
            "  harden_runner_supplemental_unpinned:\n"
            "    default: 'true'\n"
            "runs:\n"
            "  using: composite\n"
            "  steps: []\n",
            encoding="utf-8",
        )

        pins = scanner.scan_file(path)

        assert [pin.unpinned_opt_in for pin in pins] == [UnpinnedOptIn.LITERAL]


class TestAliases:
    """One scalar reached from several new locations is one pin."""

    @pytest.mark.xfail(strict=True)
    def test_step_env_anchor_consumed_by_step_config(
        self, scanner: AllowListScanner, tmp_path: Path
    ) -> None:
        """``&pin`` in a step ``env``, ``*pin`` in a later step's input."""
        path = tmp_path / "action.yaml"
        path.write_text(
            "---\n"
            "runs:\n"
            "  using: composite\n"
            "  steps:\n"
            "    - run: echo\n"
            "      shell: bash\n"
            "      env:\n"
            f"        HARDEN_RUNNER_ALLOWLIST: &pin '@{SHA_V0_1_1}'  # v0.1.1\n"
            "    - uses: lfreleng-actions/harden-runner-block-action@x\n"
            "      with:\n"
            "        config: *pin\n"
            "        supplemental_allowlist: *pin\n",
            encoding="utf-8",
        )

        pins = scanner.scan_file(path)

        assert [".".join(pin.key_path) for pin in pins] == [
            "runs.steps.0.env.HARDEN_RUNNER_ALLOWLIST"
        ]
        assert pins[0].line_number == 8


def update(path: Path) -> list[int]:
    """Scan, classify and remediate one file, as ``--allow-list update``.

    Args:
        path: File to remediate.

    Returns:
        The 1-based line of each applied fix.
    """
    pins = AllowListScanner(Config(), WORKFLOW_ORG).scan_file(path)
    findings = classify_pins(pins, {HOST_REPO: TARGET}, verify=False)
    return [fix.line_number for fix in apply_fixes(findings).applied]


def rewritten(
    before: list[str], stale: dict[int, tuple[str, str]]
) -> list[str]:
    """Return ``before`` with each stale line's ref and comment updated.

    Args:
        before: The file's lines before the update.
        stale: 1-based line to the stale ``(sha, tag)`` it carries.

    Returns:
        The lines expected after the update.
    """
    expected = list(before)
    for line, (sha, tag) in stale.items():
        expected[line - 1] = (
            before[line - 1]
            .replace(sha, SHA_V0_12_2)
            .replace(f"# {tag}", f"# {TARGET.tag}")
        )
    return expected


class TestUpdate:
    """``--allow-list update`` rewrites pins at the new locations."""

    @pytest.mark.xfail(strict=True)
    def test_action_file_pins_are_rewritten(self, tmp_path: Path) -> None:
        """Every stale pin in an action changes its ref and comment only."""
        path = tmp_path / "action.yaml"
        shutil.copyfile(FIXTURES / ACTION, path)
        before = path.read_text(encoding="utf-8").splitlines()

        lines = update(path)

        stale = {
            17: (SHA_V0_5_1, "v0.5.1"),
            30: (SHA_V0_1_1, "v0.1.1"),
            31: (SHA_V0_1_1, "v0.1.1"),
            37: (SHA_V0_1_1, "v0.1.1"),
        }
        assert lines == list(stale)
        after = path.read_text(encoding="utf-8").splitlines()
        assert after == rewritten(before, stale)
        assert after[36] == (
            f"        HARDEN_RUNNER_ALLOWLIST: '@{SHA_V0_12_2}'  # v0.12.2"
        )

    @pytest.mark.xfail(strict=True)
    def test_step_env_pin_is_rewritten(self, tmp_path: Path) -> None:
        """A workflow step's ``env`` pin changes its ref and comment only.

        The floating supplemental references opt in with a literal
        ``true`` and are left as written.
        """
        path = tmp_path / "workflow.yaml"
        shutil.copyfile(FIXTURES / WORKFLOW, path)
        before = path.read_text(encoding="utf-8").splitlines()

        lines = update(path)

        stale = {
            17: (SHA_V0_5_1, "v0.5.1"),
            37: (SHA_V0_1_1, "v0.1.1"),
            41: (SHA_V0_5_1, "v0.5.1"),
        }
        assert lines == list(stale)
        after = path.read_text(encoding="utf-8").splitlines()
        assert after == rewritten(before, stale)
        assert after[36] == (
            f"          HARDEN_RUNNER_ALLOWLIST: '@{SHA_V0_12_2}'  # v0.12.2"
        )


JAVASCRIPT_ACTION = (
    "---\n"
    "name: Example\n"
    "inputs:\n"
    "  harden_runner_allowlist:\n"
    "    description: Allow-list\n"
    f"    default: '@{SHA_V0_1_1}'  # v0.1.1\n"
    "runs:\n"
    "  using: node24\n"
    "  main: dist/index.js\n"
)


class TestCommandLine:
    """An action with a pin but no ``uses:`` reaches the allow-list stage.

    Such a file has no action calls to validate, which once dropped it
    from ``--files`` and ended the run before the allow-list stage.
    """

    @pytest.fixture
    def action(self, tmp_path: Path) -> Path:
        """Write a JavaScript action whose only pin is an input default."""
        path = tmp_path / "action.yaml"
        path.write_text(JAVASCRIPT_ACTION, encoding="utf-8")
        return path

    @staticmethod
    def run_update(root: Path, files: list[str] | None) -> RunOutcome:
        """Run ``--allow-list update`` over ``root`` with hosts stubbed.

        Args:
            root: Repository to lint.
            files: The ``--files`` arguments, if any.

        Returns:
            What the run produced.
        """
        config = Config()
        config.allow_list.org = WORKFLOW_ORG
        config.allow_list.update = True
        cache = ValidationCache(CacheConfig(cache_dir=root / "cache"))
        options = CLIOptions(path=root, files=files or [], quiet=True)

        async def resolve(*_: object) -> dict[str, LatestRelease]:
            return {HOST_REPO: TARGET}

        with mock.patch.object(AllowListResolver, "resolve", resolve):
            return _run_one_repository(config, options, cache)

    @pytest.mark.xfail(strict=True)
    @pytest.mark.parametrize(
        "files",
        [
            pytest.param(None, id="discovered"),
            pytest.param(["action.yaml"], id="named-in-files"),
        ],
    )
    def test_update_rewrites_an_action_without_action_calls(
        self, action: Path, files: list[str] | None
    ) -> None:
        """The input default is rewritten, which fails the run as any
        rewrite does."""
        outcome = self.run_update(action.parent, files)

        assert outcome.allow_list is not None
        assert outcome.allow_list.fixed_count == 1
        assert outcome.exit_code == exit_codes.DEFECTS_FOUND
        assert action.read_text(encoding="utf-8") == JAVASCRIPT_ACTION.replace(
            SHA_V0_1_1, SHA_V0_12_2
        ).replace("# v0.1.1", f"# {TARGET.tag}")

    @pytest.mark.xfail(strict=True)
    @pytest.mark.parametrize("mode", ["update", "verify"])
    def test_discovery_failure_is_unresolved(
        self, action: Path, mode: str
    ) -> None:
        """A discovery error with no action calls still fails a run that
        asked to update or verify, rather than passing unchecked."""
        config = Config()
        config.allow_list.org = WORKFLOW_ORG
        setattr(config.allow_list, mode, True)
        cache = ValidationCache(CacheConfig(cache_dir=action.parent / "cache"))
        options = CLIOptions(path=action.parent, quiet=True)

        with mock.patch(
            "gha_workflow_linter.cli._allow_list_paths",
            side_effect=OSError("unreadable"),
        ):
            outcome = _run_one_repository(config, options, cache)

        assert outcome.allow_list is not None
        assert outcome.allow_list.unresolved
        assert outcome.exit_code == exit_codes.ALLOW_LIST_UNRESOLVED
