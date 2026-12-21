# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Present pin policy findings and apply opt-in enforcement."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
import logging
from typing import TYPE_CHECKING, Any

from rich.markup import escape

from . import exit_codes
from .check_modes import CheckMode
from .console import console
from .pin_policy import PinPolicyResult, scan_repository
from .pin_policy_mirrors import apply_mirror_fixes

if TYPE_CHECKING:
    from pathlib import Path

    from .models import CLIOptions, Config
    from .pin_policy_rules import PinPolicyFinding
    from .scanner import WorkflowScanner


def run_stage(
    config: Config, options: CLIOptions, scanner: WorkflowScanner
) -> PinPolicyResult | None:
    """Run the offline check against the whole repository, unless disabled."""
    if not config.pin_policy_mode.runs:
        return None
    return _scan(options.path, scanner, verify=options.verify_pin_policy)


def _scan(
    root: Path, scanner: WorkflowScanner, *, verify: bool
) -> PinPolicyResult:
    try:
        result = scan_repository(root, scanner, verify=verify)
    except (OSError, RuntimeError) as error:
        result = PinPolicyResult(root, [], [str(error)], verify)
    logger = logging.getLogger(__name__)
    for problem in result.problems:
        logger.warning(f"pin-policy could not read {problem}")
    return result


def fix_mirrors(
    scanner: WorkflowScanner, result: PinPolicyResult | None
) -> PinPolicyResult | None:
    """Apply mirror repairs after any stages that could change source pins."""
    if result is None or scanner.config.pin_policy_mode is not CheckMode.FIX:
        return result
    logger = logging.getLogger(__name__)
    if result.problems:
        logger.warning(
            "pin-policy skipped mirror repairs because the scan was incomplete"
        )
        return replace(result, fix_failed=True)
    edits = apply_mirror_fixes(result.root, result.findings)
    for problem in edits.problems:
        logger.warning(f"pin-policy could not fix {problem}")
    findings = edits.remaining
    if edits.fixed_files:
        # A rewritten anchor can change other findings in the same file.
        result = _scan(result.root, scanner, verify=result.verify)
        unfixable = {
            replace(finding, message=None): finding
            for finding in findings
            if finding.rule == "PP005" and finding.message is not None
        }
        findings = [unfixable.get(f, f) for f in result.findings]
    problems = [*result.problems, *edits.problems]
    return replace(
        result,
        findings=findings,
        problems=problems,
        fixed_files=edits.fixed_files,
        fix_failed=bool(problems),
    )


def exit_code(result: PinPolicyResult | None) -> int:
    """Fail on writes, failed fixes, or outstanding findings under verify."""
    if result is None:
        return exit_codes.SUCCESS
    if result.verify and (result.invalid_config or result.has_findings()):
        return exit_codes.PIN_POLICY_FOUND
    if result.fix_failed or (result.verify and result.problems):
        return exit_codes.RUNTIME_ERROR
    if result.fixed_files:
        return exit_codes.DEFECTS_FOUND
    return exit_codes.SUCCESS


def _print_finding(finding: PinPolicyFinding, *, show_action: bool) -> None:
    action = f"  {escape(finding.action)}" if show_action else ""
    sha = f"  {finding.sha}" if finding.sha else ""
    comment = f"  # {escape(finding.comment)}" if finding.comment else ""
    console.print(
        f"    {escape(finding.path)}:{finding.line}{action}{sha}{comment}"
    )
    if finding.expected_sha is not None:
        expected = (
            f"  # {escape(finding.expected_comment)}"
            if finding.expected_comment is not None
            else " (no version comment)"
        )
        console.print(f"      expected {finding.expected_sha}{expected}")
    if finding.message:
        target = ""
        if finding.minimum is not None:
            target = f"minimum {escape(finding.minimum)}: "
        elif finding.coupled_path is not None:
            target = f"{escape(finding.coupled_path)}: "
        console.print(f"      {target}{escape(finding.message)}")
    if finding.suppressed:
        reason = escape(finding.suppression or "no reason given")
        console.print(f"      [dim]suppressed: {reason}[/dim]")


def _agreement(
    findings: list[PinPolicyFinding], *, show_suppressed: bool
) -> None:
    groups: dict[str, list[PinPolicyFinding]] = defaultdict(list)
    for finding in findings:
        groups[finding.action].append(finding)
    if not any(show_suppressed or not f.suppressed for f in findings):
        return
    console.print("  [bold]PP001 Action pin agreement[/bold]")
    for action, group in sorted(groups.items()):
        visible = [f for f in group if show_suppressed or not f.suppressed]
        if visible:
            count = len({f.sha for f in group})
            console.print(f"    {escape(action)}: {count} distinct pins")
            for finding in visible:
                _print_finding(finding, show_action=False)


def render_text(
    result: PinPolicyResult | None, *, show_suppressed: bool
) -> None:
    """Group visible findings under the repository and rule."""
    if result is None:
        return
    if result.fixed_files:
        console.print("[green]Updated pin policy mirrors[/green]")
        for path, count in sorted(result.fixed_files.items()):
            console.print(f"    {escape(path)}: {count} line(s) rewritten")
        console.print()
    if result.has_findings() or (show_suppressed and result.findings):
        console.print(
            f"[bold yellow]Pin policy findings for {escape(result.root.name)}[/bold yellow]"
        )
        _agreement(
            [f for f in result.findings if f.rule == "PP001"],
            show_suppressed=show_suppressed,
        )
        for rule, title in (
            ("PP002", "Copied pins"),
            ("PP003", "Minimum versions"),
            ("PP004", "Coupled files"),
            ("PP005", "Mirror lag"),
        ):
            visible = [
                f
                for f in result.findings
                if f.rule == rule and (show_suppressed or not f.suppressed)
            ]
            if visible:
                console.print(f"  [bold]{rule} {title}[/bold]")
                for finding in visible:
                    _print_finding(finding, show_action=True)
        console.print()
    count = sum(f.suppressed for f in result.findings)
    if count and not show_suppressed:
        console.print(
            f"[dim]{count} pin-policy finding(s) suppressed; use --show-suppressed for detail[/dim]"
        )


def _finding_json(finding: PinPolicyFinding) -> dict[str, Any]:
    entry = {
        "rule": finding.rule,
        "path": finding.path,
        "line": finding.line,
        "action": finding.action,
        "sha": finding.sha,
        "comment": finding.comment,
        "suppressed": finding.suppressed,
    }
    if finding.minimum is not None:
        entry["minimum"] = finding.minimum
    if finding.coupled_path is not None:
        entry["coupled_path"] = finding.coupled_path
    if finding.message is not None:
        entry["message"] = finding.message
    if finding.expected_sha is not None:
        entry["expected_sha"] = finding.expected_sha
        entry["expected_comment"] = finding.expected_comment
    return entry


def build_json(result: PinPolicyResult | None) -> dict[str, Any]:
    """Include each finding, even when a directive suppresses it."""
    findings = result.findings if result else []
    return {
        "pin_policy": {
            "checked": result is not None,
            "verify": result.verify if result else False,
            "findings": [_finding_json(finding) for finding in findings],
            "summary": {
                "total": len(findings),
                "suppressed": sum(f.suppressed for f in findings),
            },
            "problems": result.problems if result else [],
            **(
                {"fixed_files": result.fixed_files}
                if result and result.fixed_files
                else {}
            ),
        }
    }
