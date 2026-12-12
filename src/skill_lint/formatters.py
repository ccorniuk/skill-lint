"""Output formatters for skill-lint: terminal, Markdown Harness Audit Register, and JSON."""

from __future__ import annotations

import json
import os
import sys
from collections import Counter

from skill_lint.models import AuditReport, Finding
from skill_lint.rules import format_rule_catalog


def _use_color(no_color: bool) -> bool:
    if no_color or os.environ.get("NO_COLOR") is not None:
        return False
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def _paint(text: str, code: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"\033[{code}m{text}\033[0m"


def format_terminal(report: AuditReport, *, no_color: bool = False) -> str:
    """Format an AuditReport as a clean, ASCII-safe terminal report."""
    color = _use_color(no_color)
    lines: list[str] = []

    title = _paint("skill-lint audit report", "1;36", color)
    lines.append(title)
    lines.append("=" * 68)

    # Host inventory breakdown
    host_counts = Counter(s.host for s in report.skills)
    host_summary = ", ".join(f"{h}: {c}" for h, c in sorted(host_counts.items())) or "none"
    lines.append(f"Skills scanned      : {len(report.skills)} ({host_summary})")
    lines.append(f"Instruction files   : {len(report.instructions)}")
    if report.mcp_configs:
        lines.append(f"MCP configs/servers : {len(report.mcp_configs)} file(s), {report.mcp_server_count} server(s)")
    if report.misnamed_dirs:
        lines.append(f"Misnamed skill dirs : {len(report.misnamed_dirs)}")
    lines.append(
        f"Always-loaded budget: ~{report.always_loaded_tokens:,} est. tokens "
        f"(descriptions: ~{report.skill_metadata_tokens:,} + instructions: ~{report.instruction_tokens:,})"
    )
    score_color = "1;32" if report.health_score >= 85 else ("1;33" if report.health_score >= 60 else "1;31")
    lines.append(f"Harness health score: {_paint(f'{report.health_score}/100', score_color, color)}")
    lines.append("-" * 68)

    if not report.findings:
        lines.append(_paint("[PASS] No issues found.", "1;32", color))
        return "\n".join(lines)

    for finding in report.findings:
        sev = finding.severity.upper()
        if finding.severity == "error":
            badge = _paint(f"[{sev:4s}]", "1;31", color)
        elif finding.severity == "warning":
            badge = _paint(f"[WARN]", "1;33", color)
        else:
            badge = _paint(f"[{sev:4s}]", "36", color)

        rule_tag = _paint(finding.rule_id, "1", color)
        loc = ""
        if finding.path is not None:
            loc = f"{finding.path}"
            if finding.line is not None:
                loc += f":{finding.line}"
        elif finding.skill_name:
            loc = finding.skill_name
        else:
            loc = "(harness)"

        lines.append(f"{badge} {rule_tag}  {loc}")
        lines.append(f"       {finding.message}")
        if finding.suggestion:
            hint_prefix = f"[{finding.decision_hint}] " if finding.decision_hint else ""
            lines.append(_paint(f"       -> {hint_prefix}{finding.suggestion}", "2", color))

    # Optional unified diff previews for drifted skills
    drifted_with_diffs = [g for g in report.drift_groups if g.drifted and g.diff_preview]
    if drifted_with_diffs:
        lines.append("")
        lines.append(_paint("Drift Diff Previews", "1;35", color))
        lines.append("-" * 68)
        for group in drifted_with_diffs:
            lines.append(f"### {group.skill_name}")
            lines.append(group.diff_preview)
            lines.append("")

    lines.append("-" * 68)
    err_str = _paint(f"{report.error_count} error(s)", "1;31" if report.error_count else "32", color)
    warn_str = _paint(f"{report.warning_count} warning(s)", "1;33" if report.warning_count else "32", color)
    info_str = f"{report.info_count} info"
    lines.append(f"Summary: {err_str}, {warn_str}, {info_str}")
    return "\n".join(lines)


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def format_markdown(report: AuditReport) -> str:
    """Format a read-only Markdown Harness Audit & 6-Decision Change Register."""
    lines: list[str] = []
    lines.append("# AI Harness Audit Report (`skill-lint`)")
    lines.append("")
    lines.append("> **Read-only audit.** No skills or instruction files were modified.")
    lines.append("")

    # Summary table
    lines.append("## Summary")
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| :--- | :--- |")
    lines.append(f"| Skills discovered | {len(report.skills)} |")
    lines.append(f"| Always-loaded instruction files | {len(report.instructions)} |")
    lines.append(f"| MCP configs / servers | {len(report.mcp_configs)} file(s), {report.mcp_server_count} server(s) |")
    lines.append(f"| Misnamed / unreadable skill folders | {len(report.misnamed_dirs)} |")
    lines.append(f"| Harness health score | **{report.health_score} / 100** |")
    lines.append(
        f"| Always-loaded context overhead | **~{report.always_loaded_tokens:,} est. tokens** "
        f"(descriptions: ~{report.skill_metadata_tokens:,} + instructions: ~{report.instruction_tokens:,}) |"
    )
    lines.append(f"| Findings | **{report.error_count} errors**, {report.warning_count} warnings, {report.info_count} info |")
    lines.append("")

    # Host inventory
    if report.skills:
        lines.append("## Host Inventory")
        lines.append("")
        lines.append("| Host | Skills | Always-Loaded Desc Tokens | Full Body Tokens (if all loaded) |")
        lines.append("| :--- | ---: | ---: | ---: |")
        hosts = sorted({s.host for s in report.skills})
        for h in hosts:
            hs = [s for s in report.skills if s.host == h]
            desc_t = sum(s.frontmatter_est_tokens for s in hs)
            body_t = sum(s.est_tokens for s in hs)
            lines.append(f"| `{h}` | {len(hs)} | ~{desc_t:,} | ~{body_t:,} |")
        lines.append("")

    # Always-loaded instructions table
    if report.instructions:
        lines.append("## Always-Loaded Instruction Files")
        lines.append("")
        lines.append("| File | Host | Scope | Lines | Est. Tokens |")
        lines.append("| :--- | :--- | :--- | ---: | ---: |")
        for inst in report.instructions:
            lines.append(
                f"| `{_md_escape(str(inst.path))}` | `{inst.host}` | {inst.scope} | {inst.line_count} | ~{inst.est_tokens:,} |"
            )
        lines.append("")

    # Cross-host drift & duplication
    if report.drift_groups:
        lines.append("## Cross-Host Duplicates & Drift")
        lines.append("")
        lines.append("| Skill | Status | Locations |")
        lines.append("| :--- | :--- | :--- |")
        for grp in report.drift_groups:
            status = "**DRIFTED**" if grp.drifted else "Identical copy"
            locs = "<br>".join(f"`{e.host}`: `{_md_escape(str(e.path))}`" for e in grp.entries)
            lines.append(f"| `{grp.skill_name}` | {status} | {locs} |")
        lines.append("")

        for grp in report.drift_groups:
            if grp.drifted and grp.diff_preview:
                lines.append(f"<details><summary>Unified diff preview: <code>{grp.skill_name}</code></summary>")
                lines.append("")
                lines.append("```diff")
                lines.append(grp.diff_preview)
                lines.append("```")
                lines.append("")
                lines.append("</details>")
                lines.append("")

    # Competing triggers
    if report.overlaps:
        lines.append("## Competing Skill Triggers")
        lines.append("")
        lines.append("| Skill A | Skill B | Similarity | Shared Trigger Terms |")
        lines.append("| :--- | :--- | ---: | :--- |")
        for ov in report.overlaps:
            terms = ", ".join(f"`{t}`" for t in ov.shared_terms)
            lines.append(
                f"| `{ov.skill_a}` (`{ov.host_a}`) | `{ov.skill_b}` (`{ov.host_b}`) | {ov.score:.0%} | {terms} |"
            )
        lines.append("")

    # 6-Decision Change Register
    lines.append("## Proposed Change Register (Human Review Required)")
    lines.append("")
    lines.append(
        "Classify each item using the 6-way harness decision model: "
        "**Keep** | **One home** | **Load later** | **Make it a check** | **Probation** | **Retire**."
    )
    lines.append("")

    if not report.findings:
        lines.append("_No findings. Your harness passed all active rules._")
    else:
        lines.append("| Severity | Rule | Target | Issue | Suggested Action | Decision |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in report.findings:
            target = f.skill_name or (f.path.name if f.path else "(harness)")
            if f.host:
                target = f"`{target}` (`{f.host}`)"
            else:
                target = f"`{target}`"
            dec = f.decision_hint or "Review"
            lines.append(
                f"| `{f.severity.upper()}` | `{f.rule_id}` | {_md_escape(target)} | "
                f"{_md_escape(f.message)} | {_md_escape(f.suggestion or '')} | `{dec}` |"
            )
    lines.append("")
    return "\n".join(lines)


def format_json(report: AuditReport) -> str:
    """Serialize an AuditReport to indented JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_rules_table() -> str:
    """Format the built-in rule catalog for `skill-lint --list-rules`."""
    lines = [
        "skill-lint rule catalog",
        "=" * 78,
        f"{'RULE':<7} {'SEV':<8} {'CATEGORY':<12} {'DESCRIPTION'}",
        "-" * 78,
    ]
    for meta in format_rule_catalog():
        lines.append(
            f"{meta.rule_id:<7} {meta.default_severity.upper():<8} {meta.category:<12} {meta.title}"
        )
    return "\n".join(lines)
