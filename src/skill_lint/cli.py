"""Command-line interface for skill-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from skill_lint import __version__
from skill_lint.config import LintConfig
from skill_lint.discovery import discover
from skill_lint.formatters import (
    format_json,
    format_markdown,
    format_rules_table,
    format_terminal,
)
from skill_lint.rules import run_lint


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="skill-lint",
        description=(
            "Static linter and read-only harness auditor for AI agent skills "
            "(SKILL.md, CLAUDE.md, AGENTS.md, GEMINI.md) across Antigravity, Claude Code, and Codex."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Files or directories to scan (defaults to current working directory unless --all is used).",
    )
    parser.add_argument(
        "--all",
        "--home",
        dest="scan_all",
        action="store_true",
        help="Scan all standard user-level host skill & global instruction directories (~/.gemini, ~/.claude, ~/.codex, ~/.agents).",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("terminal", "markdown", "md", "json"),
        default="terminal",
        help="Output format (default: terminal). Use 'markdown' for a Harness Audit & Change Register.",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write the report to a file path instead of stdout.",
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=None,
        help="Path to a .skill-lint.json configuration file.",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to ignore (e.g. SL402,SL403).",
    )
    parser.add_argument(
        "--include-system",
        action="store_true",
        help="Include vendor-managed `.system` skill directories (skipped by default).",
    )
    parser.add_argument(
        "--diff-drift",
        action="store_true",
        help="Include unified diff previews when duplicate skills have drifted across hosts.",
    )
    parser.add_argument(
        "--overlap-threshold",
        type=float,
        default=None,
        help="Trigger similarity threshold (0.0-1.0, default: 0.42) for SL301 competing-trigger warnings.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with non-zero status on warnings as well as errors (useful in CI).",
    )
    parser.add_argument(
        "--min-score",
        type=int,
        default=None,
        help="Fail with exit code 1 if harness health score (0-100) falls below this threshold.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output.",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="Print all built-in lint rules and exit.",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"skill-lint {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        print(format_rules_table())
        return 0

    raw_paths = [Path(p) for p in args.paths]
    if not raw_paths and not args.scan_all:
        raw_paths = [Path.cwd()]

    search_dir = raw_paths[0] if raw_paths and raw_paths[0].is_dir() else Path.cwd()
    try:
        config = LintConfig.load(config_path=args.config, search_dir=search_dir)
    except ValueError as exc:
        print(f"skill-lint: error: {exc}", file=sys.stderr)
        return 2

    if args.ignore:
        for rule in args.ignore.split(","):
            cleaned = rule.strip().upper()
            if cleaned:
                config.ignore_rules.add(cleaned)
    if args.include_system:
        config.include_system = True
    if args.diff_drift:
        config.diff_drift = True
    if args.strict:
        config.strict = True
    if args.min_score is not None:
        if not 0 <= args.min_score <= 100:
            print("skill-lint: error: --min-score must be between 0 and 100", file=sys.stderr)
            return 2
        config.min_score = args.min_score
    if args.overlap_threshold is not None:
        if not 0.0 <= args.overlap_threshold <= 1.0:
            print("skill-lint: error: --overlap-threshold must be between 0.0 and 1.0", file=sys.stderr)
            return 2
        config.overlap_threshold = args.overlap_threshold

    try:
        discovery = discover(raw_paths, scan_all=args.scan_all, config=config)
    except FileNotFoundError as exc:
        print(f"skill-lint: error: {exc}", file=sys.stderr)
        return 2

    report = run_lint(discovery, config)

    if args.format == "json":
        rendered = format_json(report)
    elif args.format in ("markdown", "md"):
        rendered = format_markdown(report)
    else:
        rendered = format_terminal(report, no_color=args.no_color)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        # Write safely even on legacy Windows codepages
        try:
            print(rendered)
        except UnicodeEncodeError:
            enc = sys.stdout.encoding or "ascii"
            safe = rendered.encode(enc, errors="replace").decode(enc)
            print(safe)

    if report.error_count > 0:
        return 1
    if config.strict and report.warning_count > 0:
        return 1
    if config.min_score is not None and report.health_score < config.min_score:
        return 1
    return 0
