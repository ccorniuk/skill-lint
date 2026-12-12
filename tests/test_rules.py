"""Unit tests covering every lint rule SL001 through SL404 and false-positive guards."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from skill_lint.config import LintConfig
from skill_lint.discovery import discover
from skill_lint.rules import run_lint


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        handle.write(text)
    return path


def _body(words: int = 40) -> str:
    return "# Instructions\n\n" + " ".join(f"step{i}" for i in range(words)) + "\n"


class TestRules(unittest.TestCase):
    def _lint_dir(self, root: Path, config: LintConfig | None = None) -> tuple[list[str], object]:
        cfg = config or LintConfig()
        disc = discover([root], scan_all=False, config=cfg)
        report = run_lint(disc, cfg)
        return [f.rule_id for f in report.findings], report

    def test_schema_rules_sl001_to_sl007(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            # SL001: missing frontmatter
            _write(skills / "no-fm" / "SKILL.md", "# Just markdown\n\nNo frontmatter here.\n")
            # SL001: unclosed frontmatter
            _write(skills / "unclosed" / "SKILL.md", "---\nname: unclosed\n")
            # SL002 + SL004 + SL006: invalid slug, missing description, stub body
            _write(skills / "bad-slug" / "SKILL.md", "---\nname: Bad Slug!\n---\nShort.\n")
            # SL003 + SL005: folder name mismatch + too short description
            _write(
                skills / "wrong-folder" / "SKILL.md",
                "---\nname: right-name\ndescription: Too short.\n---\n" + _body(40),
            )
            # SL007: misnamed file in skill directory
            _write(
                skills / "broken-name" / "broken-SKILL.md",
                "---\nname: broken-name\ndescription: A valid description that is plenty long enough.\n---\n" + _body(40),
            )
            # SL007: lowercase skill.md
            _write(
                skills / "lower-case" / "skill.md",
                "---\nname: lower-case\ndescription: A valid description that is plenty long enough to trigger.\n---\n" + _body(40),
            )

            rule_ids, _ = self._lint_dir(skills)
            for expected in ("SL001", "SL002", "SL003", "SL004", "SL005", "SL006", "SL007"):
                self.assertIn(expected, rule_ids, f"Expected rule {expected} in {rule_ids}")

    def test_budget_rules_sl101_to_sl103(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _write(
                repo / "skills" / "giant-skill" / "SKILL.md",
                "---\nname: giant-skill\ndescription: Handles giant datasets and transforms records reliably.\n---\n"
                + ("line of detailed instructions here\n" * 550),
            )
            _write(repo / "CLAUDE.md", ("Always follow this long detailed rule carefully. " * 400))

            cfg = LintConfig(warn_always_loaded_tokens=500)
            rule_ids, _ = self._lint_dir(repo, cfg)
            self.assertIn("SL101", rule_ids)
            self.assertIn("SL102", rule_ids)
            self.assertIn("SL103", rule_ids)

    def test_sl103_evaluates_per_host_not_combined_across_hosts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Each host stays under 300 tokens individually, though combined they exceed 300
            _write(home / ".claude" / "CLAUDE.md", "Keep replies concise and verifiable. " * 30)
            _write(home / ".codex" / "AGENTS.md", "Keep commits clean and well tested. " * 30)

            cfg = LintConfig(warn_always_loaded_tokens=300)
            disc = discover([], scan_all=True, config=cfg, home=home)
            report = run_lint(disc, cfg)
            rule_ids = [f.rule_id for f in report.findings]
            self.assertNotIn("SL103", rule_ids)

    def test_drift_and_exact_duplicate_rules_sl201_sl202(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Drifted copy (SL201)
            _write(
                home / ".claude" / "skills" / "intake" / "SKILL.md",
                "---\nname: intake\ndescription: Audit third-party repositories for security risks before installing.\n---\n"
                + _body(35)
                + "Extra rule A.\n",
            )
            _write(
                home / ".codex" / "skills" / "intake" / "SKILL.md",
                "---\nname: intake\ndescription: Audit third-party repositories for security risks before installing.\n---\n"
                + _body(35)
                + "Different rule B.\n",
            )
            # Identical copy across CRLF vs LF (SL202, NOT SL201!)
            same_content = (
                "---\nname: deploy-notes\ndescription: Prepare release notes and deployment checklists cleanly.\n---\n"
                + _body(35)
            )
            _write(home / ".claude" / "skills" / "deploy-notes" / "SKILL.md", same_content)
            _write(
                home / ".codex" / "skills" / "deploy-notes" / "SKILL.md",
                same_content.replace("\n", "\r\n"),
            )

            cfg = LintConfig(diff_drift=True)
            disc = discover([], scan_all=True, config=cfg, home=home)
            report = run_lint(disc, cfg)

            rule_ids = [f.rule_id for f in report.findings]
            self.assertIn("SL201", rule_ids)
            self.assertIn("SL202", rule_ids)
            # Duplicate identical names must NOT also emit SL301 competing trigger warning
            self.assertNotIn("SL301", rule_ids)

            drifted_groups = [g for g in report.drift_groups if g.skill_name == "intake"]
            self.assertEqual(len(drifted_groups), 1)
            self.assertTrue(drifted_groups[0].drifted)
            self.assertIn("Extra rule A.", drifted_groups[0].diff_preview)

    def test_competing_triggers_and_repeated_rules_sl301_sl302(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            shared_rule = (
                "- Never modify production database migrations without first creating a verified snapshot backup and approval.\n"
            )
            _write(
                skills / "tiktok-clips" / "SKILL.md",
                "---\nname: tiktok-clips\n"
                "description: Cut vertical TikTok video clips, write punchy captions, hooks, and hashtags for short-form retention.\n"
                "---\n" + _body(30) + shared_rule,
            )
            _write(
                skills / "tiktok-adapter" / "SKILL.md",
                "---\nname: tiktok-adapter\n"
                "description: Adapt long video clips into vertical TikTok captions, punchy hooks, and hashtags for short-form retention.\n"
                "---\n" + _body(30) + shared_rule,
            )
            _write(
                skills / "sql-optimizer" / "SKILL.md",
                "---\nname: sql-optimizer\n"
                "description: Analyze Postgres query plans, indexes, vacuum statistics, and slow SQL joins.\n"
                "---\n" + _body(30),
            )

            rule_ids, report = self._lint_dir(skills)
            self.assertIn("SL301", rule_ids)
            self.assertIn("SL302", rule_ids)
            # Only tiktok-clips vs tiktok-adapter should overlap, not sql-optimizer
            self.assertEqual(len(report.overlaps), 1)
            pair = {report.overlaps[0].skill_a, report.overlaps[0].skill_b}
            self.assertEqual(pair, {"tiktok-clips", "tiktok-adapter"})

    def test_portability_and_safety_sl401_to_sl404_and_false_positive_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            # Create one existing reference file
            _write(skills / "risky" / "references" / "valid.md", "# Valid ref\n")
            fake_github_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            _write(
                skills / "risky" / "SKILL.md",
                "---\nname: risky\ndescription: Exercise portability, link checking, and secret detection rules.\n---\n"
                + _body(30)
                + "Good link: [valid](references/valid.md)\n"
                + "Broken link: [missing](references/does-not-exist.md)\n"
                + "Template link ignored: [ok](references/<slug>.md)\n"
                + "External link ignored: [site](https://example.com/docs)\n"
                + "Hardcoded path: C:\\Users\\jdoe\\secret-folder\\tool.py\n"
                + "Host hook: Use SessionStart and invoke_subagent here.\n"
                + f"Leaked token: {fake_github_token}\n",
            )

            # Clean skill with placeholders only -> zero SL401/SL402/SL403/SL404 findings
            _write(
                skills / "clean-skill" / "SKILL.md",
                "---\nname: clean-skill\ndescription: Clean portable skill verifying placeholder filters work properly.\n---\n"
                + _body(35)
                + "Example placeholder path: C:\\Users\\your-user\\projects, C:\\Users\\...\\docs, and /home/alice/work\n"
                + "Example placeholder token: `sk-example-xxxxxxxxxxxxxxxxxxxxxxxxxxxx`\n"
                + "```bash\n# inside code fence: [ignored](references/not-real.md)\n```\n",
            )

            rule_ids, report = self._lint_dir(skills)
            for expected in ("SL401", "SL402", "SL403", "SL404"):
                self.assertIn(expected, rule_ids, f"Expected {expected} in {rule_ids}")

            clean_findings = [f for f in report.findings if f.skill_name == "clean-skill"]
            self.assertEqual(clean_findings, [], f"Unexpected false positives on clean-skill: {clean_findings}")

    def test_duplicate_frontmatter_and_sibling_skill_reference(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            # Duplicate YAML frontmatter block inside body should trigger SL001
            _write(
                skills / "dup-fm" / "SKILL.md",
                "---\nname: dup-fm\ndescription: First valid description that shadows the real one below.\n---\n\n"
                "---\nname: dup-fm\ndescription: Second shadowed frontmatter block.\n---\n\n"
                + _body(35),
            )
            # Valid sibling skill reference should NOT trigger SL401
            _write(skills / "content-review" / "references" / "ai-patterns.md", "# Patterns\n")
            _write(
                skills / "content-review" / "SKILL.md",
                "---\nname: content-review\ndescription: Review drafts against editorial checklists and quality gates.\n---\n"
                + _body(35),
            )
            _write(
                skills / "drafter" / "SKILL.md",
                "---\nname: drafter\ndescription: Draft technical blog posts and tutorials cleanly from scratch.\n---\n"
                + _body(35)
                + "See content-review's `references/ai-patterns.md` for banned phrases.\n",
            )

            _, report = self._lint_dir(skills)
            dup_rules = [f.rule_id for f in report.findings if f.skill_name == "dup-fm"]
            self.assertIn("SL001", dup_rules)
            drafter_sl401 = [f for f in report.findings if f.skill_name == "drafter" and f.rule_id == "SL401"]
            self.assertEqual(drafter_sl401, [], f"Unexpected sibling false positive: {drafter_sl401}")

    def test_strict_yaml_syntax_traps_caught_by_sl001(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            # Unquoted leading `[` with trailing text (real Antigravity/Go yaml.v3 crash)
            _write(
                skills / "bracket-trap" / "SKILL.md",
                "---\n"
                "name: bracket-trap\n"
                "description: Valid description explaining when to run this skill.\n"
                'argument-hint: [natural language description] e.g. "run check"\n'
                "---\n" + _body(35),
            )
            # Unquoted `: ` inside plain scalar
            _write(
                skills / "colon-trap" / "SKILL.md",
                "---\n"
                "name: colon-trap\n"
                "description: Use this skill: it breaks strict YAML when unquoted.\n"
                "---\n" + _body(35),
            )

            _, report = self._lint_dir(skills)
            b_errs = [f for f in report.findings if f.skill_name == "bracket-trap" and f.rule_id == "SL001"]
            c_errs = [f for f in report.findings if f.skill_name == "colon-trap" and f.rule_id == "SL001"]
            self.assertEqual(len(b_errs), 1)
            self.assertEqual(b_errs[0].line, 4)
            self.assertEqual(len(c_errs), 1)
            self.assertEqual(c_errs[0].line, 3)

    def test_mcp_config_credential_and_bloat_rules_sl501_sl502(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            # 3 MCP servers (above custom threshold of 2) + 1 hardcoded secret + 1 safe ${ENV_VAR}
            mcp_payload = {
                "mcpServers": {
                    "github": {"command": "npx", "env": {"GITHUB_TOKEN": "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"}},
                    "notion": {"command": "npx", "env": {"NOTION_API_KEY": "${NOTION_API_KEY}"}},
                    "slack": {"command": "npx", "env": {"SLACK_BOT_SECRET": "super_secret_literal_value_12345"}},
                }
            }
            (repo / ".mcp.json").write_text(json.dumps(mcp_payload), encoding="utf-8")

            cfg = LintConfig(max_mcp_servers_per_host=2)
            rule_ids, report = self._lint_dir(repo, cfg)
            self.assertEqual(report.mcp_server_count, 3)
            self.assertEqual(rule_ids.count("SL501"), 2)  # github + slack only; notion ${VAR} ignored!
            self.assertIn("SL502", rule_ids)
            self.assertLess(report.health_score, 80)


if __name__ == "__main__":
    unittest.main()
