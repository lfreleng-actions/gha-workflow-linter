# SPDX-License-Identifier: Apache-2.0
# SPDX-FileCopyrightText: 2026 The Linux Foundation

"""Present pin policy findings and apply opt-in enforcement."""

from __future__ import annotations

from collections import defaultdict
import logging
from typing import TYPE_CHECKING, Any

from rich.markup import escape

from . import exit_codes
from .console import console
from .pin_policy import PinPolicyResult, scan_repository

if TYPE_CHECKING:
    from .models import CLIOptions, Config
    from .pin_policy_rules import PinPolicyFinding
    from .scanner import WorkflowScanner


def run_stage(
    config: Config, options: CLIOptions, scanner: WorkflowScanner
) -> PinPolicyResult | None:
    """Run the offline check against the whole repository, unless disabled."""
    if not config.pin_policy_mode.runs:
        return None
    try:
        result = scan_repository(
            options.path, scanner, verify=options.verify_pin_policy
        )
    except (OSError, RuntimeError) as error:
        result = PinPolicyResult(
            options.path, [], [str(error)], options.verify_pin_policy
        )
    logger = logging.getLogger(__name__)
    for problem in result.problems:
        logger.warning(f"pin-policy could not read {problem}")
    return result


def exit_code(result: PinPolicyResult | None) -> int:
    """Enforce unsuppressed findings or scan errors only when asked."""
    if result is None or not result.verify:
        return exit_codes.SUCCESS
    if result.invalid_config or result.has_findings():
        return exit_codes.PIN_POLICY_FOUND
    return exit_codes.RUNTIME_ERROR if result.problems else exit_codes.SUCCESS


def _print_finding(finding: PinPolicyFinding, *, show_action: bool) -> None:
    action = f"  {escape(finding.action)}" if show_action else ""
    sha = f"  {finding.sha}" if finding.sha else ""
    comment = f"  # {escape(finding.comment)}" if finding.comment else ""
    console.print(
        f"    {escape(finding.path)}:{finding.line}{action}{sha}{comment}"
    )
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
        }
    }
