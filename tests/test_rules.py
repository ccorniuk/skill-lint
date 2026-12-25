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

    def test_sl501_bearer_placeholder_interpolation_and_non_secret_suffixes(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            mcp_payload = {
                "mcpServers": {
                    "hf": {
                        "url": "https://example.com/mcp",
                        "headers": {
                            "Authorization": "Bearer ${input:hf_token}",
                            "X-Alt": "Bearer ${NOTION_API_KEY}",
                            "X-Win": "Token %API_TOKEN%",
                            "X-Mustache": "Bearer {{api_token}}",
                            "X-Angle": "Bearer <token>",
                            "X-Shell": "Bearer $MY_TOKEN",
                        },
                        "env": {
                            "AUTH_SERVER_URL": "https://auth.example.com/oauth2",
                            "TOKEN_CACHE_DIR": "/var/cache/tokens",
                            "CREDENTIAL_PROVIDER": "default_chain",
                            "AUTH_METHOD": "oauth2_pkce_flow",
                        },
                    },
                    "leaked-url": {
                        "env": {
                            "AUTH_URL": "ghp_A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
                        }
                    },
                }
            }
            (repo / ".mcp.json").write_text(json.dumps(mcp_payload), encoding="utf-8")
            rule_ids, report = self._lint_dir(repo)
            sl501 = [f for f in report.findings if f.rule_id == "SL501"]
            self.assertEqual(len(sl501), 1)
            self.assertIn("leaked-url", sl501[0].message)

    def test_sl201_translations_partitioned_and_three_copy_diff_preview(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            for loc, extra in [("en", "English text."), ("zh-cn", "Chinese text."), ("ja", "Japanese text.")]:
                _write(
                    skills / loc / "demo" / "SKILL.md",
                    f"---\nname: demo\ndescription: Demo skill explaining localization clearly.\n---\n{extra}\n" + _body(35),
                )
            _write(
                skills / "locales" / "fr" / "demo" / "SKILL.md",
                "---\nname: demo\ndescription: Demo skill explaining localization clearly.\n---\nFrench text.\n" + _body(35),
            )
            _, rep_loc = self._lint_dir(skills)
            sl201_loc = [f for f in rep_loc.findings if f.rule_id == "SL201"]
            self.assertEqual(sl201_loc, [])

            # 3-copy drift: first two copies match, third copy drifted -> diff must compare differing copies!
            home = Path(tmp) / "home"
            base_txt = (
                "---\nname: sync-me\ndescription: Sync this skill cleanly across hosts.\n---\n" + _body(35)
            )
            _write(home / ".claude" / "skills" / "sync-me" / "SKILL.md", base_txt)
            _write(home / ".codex" / "skills" / "sync-me" / "SKILL.md", base_txt)
            _write(home / ".gemini" / "config" / "skills" / "sync-me" / "SKILL.md", base_txt + "Third copy drift line.\n")
            cfg = LintConfig(diff_drift=True)
            disc = discover([], scan_all=True, config=cfg, home=home)
            rep_3 = run_lint(disc, cfg)
            drifted = [g for g in rep_3.drift_groups if g.skill_name == "sync-me"]
            self.assertEqual(len(drifted), 1)
            self.assertTrue(drifted[0].drifted)
            self.assertIn("Third copy drift line.", drifted[0].diff_preview)

    def test_sl401_symlinked_skill_inline_code_placeholders_and_plugin_layout(self) -> None:
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Symlinked SKILL.md target parent check (mock Path.resolve to test deterministically on Windows)
            apparent = root / "links" / "alpha"
            real = root / "real" / "alpha"
            _write(real / "references" / "real-guide.md", "# Real Guide\n")
            _write(
                apparent / "SKILL.md",
                "---\nname: alpha\ndescription: Alpha skill verifying symlinked relative refs.\n---\n"
                + _body(35)
                + "See [guide](references/real-guide.md).\n",
            )
            orig_resolve = Path.resolve

            def fake_resolve(self: Path, strict: bool = False) -> Path:
                if self == apparent / "SKILL.md":
                    return real / "SKILL.md"
                return orig_resolve(self, strict=strict)

            with patch.object(Path, "resolve", fake_resolve):
                _, rep_sym = self._lint_dir(root / "links")
            self.assertEqual([f for f in rep_sym.findings if f.rule_id == "SL401"], [])

            # Inline code span masking, RFC 3986 schemes, placeholders, and hard error for real missing ref
            plugins = root / "plugins"
            _write(
                plugins / "one" / "skills" / "one" / "SKILL.md",
                "---\nname: one\ndescription: Plugin one verifying cross-plugin and placeholder link guards.\n---\n"
                + _body(35)
                + "Inline `[link](path/to/file.md)` and [ftp](ftp://example.com/x) and [dots](...) and [eg](your-skill/example.md).\n"
                + "Example: e.g. [sample](my-skill/demo.md) and [bracket](references/[name].md).\n"
                + "Cross-plugin possessive: two's `references/spec.md`.\n"
                + "Cross-plugin named: [spec](two/references/spec.md) and [rel](../two/skills/two/references/spec.md).\n"
                + "Real broken: [missing](references/missing.md).\n",
            )
            _write(plugins / "two" / "skills" / "two" / "references" / "spec.md", "# Spec\n")
            _write(
                plugins / "two" / "skills" / "two" / "SKILL.md",
                "---\nname: two\ndescription: Plugin two providing shared spec references.\n---\n" + _body(35),
            )
            _, rep_pl = self._lint_dir(plugins)
            sl401 = [f for f in rep_pl.findings if f.rule_id == "SL401"]
            self.assertEqual(len(sl401), 1)
            self.assertIn("references/missing.md", sl401[0].message)

    def test_sl301_negative_scope_and_1500_skill_performance(self) -> None:
        import random
        import time
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_competing_triggers

        with tempfile.TemporaryDirectory() as tmp:
            skills = Path(tmp) / "skills"
            _write(
                skills / "video-editor" / "SKILL.md",
                "---\nname: video-editor\n"
                "description: Edit camera footage, color grade clips, and export YouTube videos. "
                "Do NOT trigger for podcast transcripts, blog drafting, or newsletter campaigns.\n---\n"
                + _body(35),
            )
            _write(
                skills / "blog-writer" / "SKILL.md",
                "---\nname: blog-writer\n"
                "description: Write podcast transcripts, blog drafting, and newsletter campaigns cleanly. "
                "Not for camera footage or color grading.\n---\n"
                + _body(35),
            )
            _, rep = self._lint_dir(skills)
            self.assertEqual([f for f in rep.findings if f.rule_id == "SL301"], [])

        random.seed(42)
        vocab = [f"domain{i}" for i in range(400)] + [
            "deploy", "cloud", "docker", "kube", "react", "python", "sql",
            "video", "audio", "email", "slack", "notion", "github", "lint", "audit",
        ]
        synth = [
            SkillDoc(
                path=Path(f"/fake/skills/skill-{i}/SKILL.md"),
                skill_dir=Path(f"/fake/skills/skill-{i}"),
                host="workspace",
                raw_text="",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={
                    "name": f"skill-{i}",
                    "description": "Automate " + " ".join(random.sample(vocab, 10)) + " pipelines reliably for engineering teams.",
                },
                frontmatter_raw="",
                body="word " * 40,
                body_start_line=5,
                line_count=50,
                word_count=40,
                est_tokens=60,
                frontmatter_est_tokens=20,
                content_hash=f"hash-{i}",
            )
            for i in range(1500)
        ]
        t0 = time.perf_counter()
        _check_competing_triggers(synth, LintConfig(), [])
        elapsed = time.perf_counter() - t0
        self.assertLess(elapsed, 1.0, f"1,500-skill overlap check too slow: {elapsed:.3f}s")

    def test_sl404_finditer_sl402_escapes_and_sl302_instruction_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tok_a = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
            tok_b = "gho_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2"
            _write(
                root / "skills" / "sec-check" / "SKILL.md",
                "---\nname: sec-check\ndescription: Verify secret finditer and path escape handling.\n---\n"
                + _body(35)
                + f"# example line must not hide real tokens: {tok_a} {tok_b}\n"
                + "Forward slash path: C:/Users/jdoe/app\n"
                + "Escapes ignored: D:\\n E:\\t F:\\d+ G:\\s* H:\\w+ I:\\b\n"
                + "Trailing punct ignored: /home/user.\n",
            )
            _, rep = self._lint_dir(root / "skills")
            sl404 = [f for f in rep.findings if f.rule_id == "SL404"]
            self.assertEqual(len(sl404), 2)
            sl402 = [f for f in rep.findings if f.rule_id == "SL402"]
            self.assertEqual(len(sl402), 1)
            self.assertIn("C:/Users/jdoe", sl402[0].message)
            self.assertNotIn("D:\\n", sl402[0].message)
            self.assertNotIn("/home/user", sl402[0].message)

            # SL302 distinguishes global vs workspace instruction paths
            home = root / "home"
            shared_line = "Always validate inputs, check error codes, and verify outputs before declaring any task finished.\n"
            _write(home / ".claude" / "CLAUDE.md", shared_line)
            _write(root / "ws" / "CLAUDE.md", shared_line)
            disc = discover([root / "ws"], scan_all=True, config=LintConfig(), home=home)
            rep_inst = run_lint(disc, LintConfig())
            sl302 = [f for f in rep_inst.findings if f.rule_id == "SL302"]
            self.assertEqual(len(sl302), 1)
            self.assertIn("global:", sl302[0].message)
            self.assertIn("workspace:", sl302[0].message)

    def test_sl201_path_filename_and_content_translation_detection(self) -> None:
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_drift_and_duplicates, _detect_content_language, _detect_locale_tag

        def _make_doc(path: Path, name: str, desc: str, body: str, h: str) -> SkillDoc:
            return SkillDoc(
                path=path,
                skill_dir=path.parent,
                host="workspace",
                raw_text=f"---\nname: {name}\ndescription: {desc}\n---\n{body}\n",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": name, "description": desc},
                frontmatter_raw="",
                body=body,
                body_start_line=5,
                line_count=20,
                word_count=40,
                est_tokens=60,
                frontmatter_est_tokens=20,
                content_hash=h,
            )

        # Direct locale path & filename helper checks
        self.assertEqual(_detect_locale_tag(Path("/repo/skills-zh/demo/SKILL.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/skills_ja/demo/SKILL.md"), "demo"), "ja")
        self.assertEqual(_detect_locale_tag(Path("/repo/cn-skills/demo/SKILL.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/zh_skills/demo/SKILL.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/zh_CN/demo/SKILL.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/locales/chinese/demo/SKILL.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/chinese/demo/SKILL.md"), "demo"), "")
        self.assertEqual(_detect_locale_tag(Path("/repo/my-skill-zh/SKILL.md"), "my-skill-zh"), "")
        self.assertEqual(_detect_locale_tag(Path("/repo/my-skill.ja/SKILL.md"), "my-skill.ja"), "")
        self.assertEqual(_detect_locale_tag(Path("/repo/docs-es/demo/SKILL.md"), "demo"), "es")
        self.assertEqual(_detect_locale_tag(Path("/repo/demo/SKILL.ja.md"), "demo"), "ja")
        self.assertEqual(_detect_locale_tag(Path("/repo/demo/SKILL_zh_CN.md"), "demo"), "zh")

        # Must NOT falsely match English directory/skill names
        for english_name in ("plugin-id", "sign-in", "say-no", "edit-it", "de-dup", "es-lint", "say-hi", "get-ar"):
            self.assertEqual(_detect_locale_tag(Path(f"/repo/skills/{english_name}/SKILL.md"), english_name), "")

        # Content-only translation tests (zero locale folder name!)
        en_desc = "Generate structured project reports and verify all output files before finishing the workflow."
        en_body = "Use this skill when the user wants to build, check, and save project reports with clear instructions."
        translated_samples = [
            ("zh", "生成结构化项目报告并在完成工作流前验证所有输出文件。", "当用户需要创建、检查并保存项目报告时使用此技能，并确保所有输出文件准确无误。"),
            ("ja", "構造化されたプロジェクトレポートを作成し、完了前にすべての出力ファイルを検証します。", "ユーザーがプロジェクトレポートの作成、確認、保存を行うときにこのスキルを使用してください。"),
            ("ko", "구조화된 프로젝트 보고서를 생성하고 워크플로를 완료하기 전에 모든 출력 파일을 검증합니다.", "사용자가 프로젝트 보고서를 작성, 확인 및 저장하려고 할 때 이 스킬을 사용하세요."),
            ("es", "Usa esta habilidad para crear informes del proyecto y verificar los archivos antes de terminar.", "Cuando el usuario necesita generar, buscar, mostrar y guardar los informes con instrucciones claras para todos los pasos."),
            ("fr", "Utilisez cette compétence pour créer des rapports du projet et vérifier les fichiers avant la fin.", "Quand vous voulez utiliser cet outil pour écrire, lire, chercher et afficher les fichiers avec des étapes claires."),
            ("de", "Verwenden Sie diese Fähigkeit, um Projektberichte zu erstellen und die Dateien vor dem Ende zu prüfen.", "Wenn der Benutzer Berichte erstellen, lesen, schreiben und speichern muss, nutzen Sie diese Anweisungen mit klaren Schritten."),
        ]

        docs = [_make_doc(Path("/repo/a/demo/SKILL.md"), "demo", en_desc, en_body, "h-en")]
        for idx, (lang, t_desc, t_body) in enumerate(translated_samples):
            doc = _make_doc(Path(f"/repo/b{idx}/demo/SKILL.md"), "demo", t_desc, t_body, f"h-{lang}")
            self.assertEqual(_detect_content_language(doc), lang, f"Failed content detection for {lang}")
            docs.append(doc)

        # Path-based translations with English content still partitioned properly against English roots
        for idx, rel in enumerate((
            "skills-zh/demo-p/SKILL.md",
            "zh_CN/demo-z/SKILL.md",
            "locales/chinese/demo-c/SKILL.md",
            "demo-j/SKILL.ja.md",
        )):
            sname = Path(rel).parent.name
            path_docs = [
                _make_doc(Path(f"/repo/root{idx}/{sname}/SKILL.md"), sname, en_desc, en_body, f"h-en-p-{idx}"),
                _make_doc(Path(f"/repo/loc{idx}/{rel}"), sname, en_desc, en_body, f"h-loc-{idx}"),
            ]
            path_findings: list = []
            _check_drift_and_duplicates(path_docs, LintConfig(), path_findings)
            self.assertEqual(
                [f for f in path_findings if f.rule_id == "SL201"],
                [],
                f"Unexpected translation SL201 false alarm for {rel}: {path_findings}",
            )

        findings: list = []
        _check_drift_and_duplicates(docs, LintConfig(), findings)
        sl201 = [f for f in findings if f.rule_id == "SL201"]
        self.assertEqual(sl201, [], f"Unexpected translation SL201 false alarms: {sl201}")

        # Genuine English-vs-English drift (including en/ vs root) MUST still emit SL201
        en_drift_docs = [
            _make_doc(Path("/repo/en/demo/SKILL.md"), "demo", en_desc, en_body + " Extra A.", "h-en-1"),
            _make_doc(Path("/repo/root/demo/SKILL.md"), "demo", en_desc, en_body + " Extra B.", "h-en-2"),
        ]
        findings_en: list = []
        _check_drift_and_duplicates(en_drift_docs, LintConfig(), findings_en)
        self.assertEqual(len([f for f in findings_en if f.rule_id == "SL201"]), 1)

        # English skill quoting a short foreign phrase stays "en" -> still emits SL201 on drift
        quoted_doc = _make_doc(
            Path("/repo/other/demo/SKILL.md"),
            "demo",
            en_desc + " Example phrase: 'pour les fichiers avec des rapports'.",
            en_body,
            "h-quoted",
        )
        self.assertEqual(_detect_content_language(quoted_doc), "en")
        findings_q: list = []
        _check_drift_and_duplicates([en_drift_docs[1], quoted_doc], LintConfig(), findings_q)
        self.assertEqual(len([f for f in findings_q if f.rule_id == "SL201"]), 1)

        # `plugin-id` vs `plugin-id` drift MUST still emit SL201 (no false Indonesian match!)
        pid_docs = [
            _make_doc(Path("/repo/a/plugin-id/SKILL.md"), "plugin-id", en_desc, en_body + " v1", "h-pid-1"),
            _make_doc(Path("/repo/b/plugin-id/SKILL.md"), "plugin-id", en_desc, en_body + " v2", "h-pid-2"),
        ]
        findings_pid: list = []
        _check_drift_and_duplicates(pid_docs, LintConfig(), findings_pid)
        self.assertEqual(len([f for f in findings_pid if f.rule_id == "SL201"]), 1)

        # Genuine zh-vs-zh drift across folder alias `zh_CN` and `chinese` STILL emits SL201
        zh_drift_docs = [
            _make_doc(Path("/repo/zh_CN/demo/SKILL.md"), "demo", translated_samples[0][1], translated_samples[0][2] + " 第一版。", "h-zh-1"),
            _make_doc(Path("/repo/chinese/demo/SKILL.md"), "demo", translated_samples[0][1], translated_samples[0][2] + " 第二版。", "h-zh-2"),
        ]
        findings_zh: list = []
        _check_drift_and_duplicates(zh_drift_docs, LintConfig(), findings_zh)
        self.assertEqual(len([f for f in findings_zh if f.rule_id == "SL201"]), 1)

    def test_sl301_prefix_index_matches_exact_brute_force(self) -> None:
        import math
        import random
        from collections import Counter
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_competing_triggers, _extract_meaningful_terms

        random.seed(123)
        domains = ["deploy", "cloud", "docker", "kube", "react", "python", "sql", "video", "audio", "email", "slack", "notion", "github", "lint", "audit"]
        verbs = ["automate", "build", "check", "debug", "export", "generate", "migrate", "monitor", "optimize", "validate"]
        synth = [
            SkillDoc(
                path=Path(f"/fake/skills/s-{i}/SKILL.md"),
                skill_dir=Path(f"/fake/skills/s-{i}"),
                host="workspace",
                raw_text="",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={
                    "name": f"s-{i}",
                    "description": (
                        f"{random.choice(verbs)} {random.choice(domains)} "
                        f"{random.choice(verbs)} {random.choice(domains)} "
                        f"topic{i % 25} group{i % 15} workflow."
                    ),
                },
                frontmatter_raw="",
                body="word " * 30,
                body_start_line=5,
                line_count=40,
                word_count=30,
                est_tokens=50,
                frontmatter_est_tokens=18,
                content_hash=f"h-{i}",
            )
            for i in range(180)
        ]

        cfg = LintConfig(overlap_threshold=0.30)
        fast_pairs = _check_competing_triggers(synth, cfg, [])
        fast_map = {
            tuple(sorted((p.skill_a, p.skill_b))): p.score
            for p in fast_pairs
        }

        # Exact brute-force reference computation
        term_lists = [_extract_meaningful_terms(s.description) for s in synth]
        df: Counter[str] = Counter()
        for terms in term_lists:
            df.update(set(terms))
        n = len(synth)
        vecs: list[dict[str, float]] = []
        unis: list[set[str]] = []
        for terms in term_lists:
            tf = Counter(terms)
            vec: dict[str, float] = {}
            uni: set[str] = set()
            for t, c in tf.items():
                idf = math.log((n + 1.0) / (df[t] + 1.0)) + 1.0
                w = (1.0 + math.log(c)) * idf
                if " " in t:
                    w *= 1.15
                else:
                    uni.add(t)
                vec[t] = w
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            vecs.append({t: v / norm for t, v in vec.items()})
            unis.append(uni)

        brute_map: dict[tuple[str, str], float] = {}
        for i in range(n):
            for j in range(i + 1, n):
                score = sum(w * vecs[j][t] for t, w in vecs[i].items() if t in vecs[j])
                if score >= cfg.overlap_threshold and len(unis[i] & unis[j]) >= 3:
                    key = tuple(sorted((synth[i].display_name, synth[j].display_name)))
                    brute_map[key] = score

        self.assertGreater(len(brute_map), 50, "Synthetic corpus should produce many overlapping pairs")
        self.assertEqual(set(fast_map.keys()), set(brute_map.keys()))
        for key, b_score in brute_map.items():
            self.assertAlmostEqual(fast_map[key], b_score, places=11)

    def test_models_future_annotations_and_resolved_file_path(self) -> None:
        models_src = (Path(__file__).resolve().parent.parent / "src" / "skill_lint" / "models.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("from __future__ import annotations", models_src)

        with tempfile.TemporaryDirectory() as tmp:
            skills_root = Path(tmp) / "skills"
            skill_file = _write(
                skills_root / "alpha" / "SKILL.md",
                "---\nname: alpha\ndescription: Alpha skill checking resolved_path points to file.\n---\n" + _body(35),
            )
            # Tree discovery path
            disc_tree = discover([skills_root], scan_all=False, config=LintConfig())
            self.assertEqual(len(disc_tree.skills), 1)
            self.assertEqual(disc_tree.skills[0].resolved_path, skill_file.resolve())
            self.assertTrue(disc_tree.skills[0].resolved_path.is_file())
            self.assertEqual(disc_tree.skills[0].scan_root, skills_root)

            # Single-file discovery path
            disc_file = discover([skill_file], scan_all=False, config=LintConfig())
            self.assertEqual(len(disc_file.skills), 1)
            self.assertEqual(disc_file.skills[0].resolved_path, skill_file.resolve())
            self.assertTrue(disc_file.skills[0].resolved_path.is_file())

    def test_locale_skill_names_and_immediate_parent_excluded(self) -> None:
        from skill_lint.rules import _detect_locale_tag

        tricky_names = (
            "english-teacher",
            "chinese-cooking",
            "code-polish",
            "french-press",
            "ko-fi",
            "data-de",
            "skill-fr",
            "zh-guide",
            "my-skill-es",
            "japanese-tutor",
            "translate-to-chinese",
            "my-skill-zh",
            "my-skill.ja",
        )
        for folder in tricky_names:
            self.assertEqual(
                _detect_locale_tag(Path(f"/repo/skills/{folder}/SKILL.md"), folder),
                "",
                f"Skill folder matching name falsely tagged as locale: {folder}",
            )
            self.assertEqual(
                _detect_locale_tag(Path(f"/repo/skills/{folder}/SKILL.md"), "different-name"),
                "",
                f"Immediate parent folder falsely tagged as locale: {folder}",
            )
        # Nested directory equal to skill_name is also skipped
        self.assertEqual(
            _detect_locale_tag(Path("/repo/skills/translate-to-chinese/sub/SKILL.md"), "translate-to-chinese"),
            "",
        )

    def test_locale_full_names_and_colliding_codes_restricted(self) -> None:
        from skill_lint.rules import _detect_locale_tag

        for name in ("polish", "english", "turkish", "dutch", "french", "chinese"):
            self.assertEqual(
                _detect_locale_tag(Path(f"/repo/skills/{name}/demo/SKILL.md"), "demo"),
                "",
                f"Standalone full language name falsely tagged: {name}",
            )
        for code in ("id", "no", "it", "hi", "ro", "in", "ar"):
            self.assertEqual(
                _detect_locale_tag(Path(f"/repo/skills/{code}/demo/SKILL.md"), "demo"),
                "",
                f"Colliding 2-letter standalone code falsely tagged: {code}",
            )

        # Allowed directly under locale containers
        self.assertEqual(_detect_locale_tag(Path("/repo/locales/french/demo/SKILL.md"), "demo"), "fr")
        self.assertEqual(_detect_locale_tag(Path("/repo/translations/chinese/demo/SKILL.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/locales/id/demo/SKILL.md"), "demo"), "id")
        self.assertEqual(_detect_locale_tag(Path("/repo/i18n/it/demo/SKILL.md"), "demo"), "it")
        self.assertEqual(_detect_locale_tag(Path("/repo/translations/ar/demo/SKILL.md"), "demo"), "ar")

        # Allowed in localized filenames
        self.assertEqual(_detect_locale_tag(Path("/repo/demo/SKILL.french.md"), "demo"), "fr")
        self.assertEqual(_detect_locale_tag(Path("/repo/demo/SKILL.chinese.md"), "demo"), "zh")
        self.assertEqual(_detect_locale_tag(Path("/repo/demo/SKILL.it.md"), "demo"), "it")
        self.assertEqual(_detect_locale_tag(Path("/repo/demo/SKILL.id.md"), "demo"), "id")

    def test_locale_bounded_to_scan_root(self) -> None:
        from skill_lint.rules import _detect_locale_tag

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app_de = base / "my-app-de"
            zh_portal = base / "zh-portal"
            _write(
                app_de / ".claude" / "skills" / "foo" / "SKILL.md",
                "---\nname: foo\ndescription: Foo skill inside a German-suffixed repo root.\n---\n" + _body(35) + "Variant A.\n",
            )
            _write(
                base / "other" / "foo" / "SKILL.md",
                "---\nname: foo\ndescription: Foo skill inside a German-suffixed repo root.\n---\n" + _body(35) + "Variant B.\n",
            )
            _write(
                zh_portal / "skills" / "demo" / "SKILL.md",
                "---\nname: demo\ndescription: Demo skill inside a zh-prefixed workspace root.\n---\n" + _body(35) + "Copy 1.\n",
            )
            _write(
                base / "plain" / "demo" / "SKILL.md",
                "---\nname: demo\ndescription: Demo skill inside a zh-prefixed workspace root.\n---\n" + _body(35) + "Copy 2.\n",
            )

            cfg = LintConfig()
            disc = discover(
                [app_de, base / "other", zh_portal / "skills", base / "plain"],
                scan_all=False,
                config=cfg,
            )
            for s in disc.skills:
                self.assertEqual(_detect_locale_tag(s.path, s.display_name, scan_root=s.scan_root), "")

            report = run_lint(disc, cfg)
            sl201_names = {f.skill_name for f in report.findings if f.rule_id == "SL201"}
            self.assertEqual(sl201_names, {"foo", "demo"})

    def test_locale_nested_container_not_masked_by_outer(self) -> None:
        from skill_lint.rules import _detect_locale_tag

        self.assertEqual(
            _detect_locale_tag(Path("/repo/translations/project/locales/fr/export/SKILL.md"), "export"),
            "fr",
        )
        self.assertEqual(
            _detect_locale_tag(Path("/repo/translations/project/fr/export/SKILL.md"), "export"),
            "fr",
        )
        self.assertEqual(
            _detect_locale_tag(Path("/repo/translations/export/SKILL.md"), "export"),
            "translations",
        )

    def test_english_locale_tag_normalization(self) -> None:
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_drift_and_duplicates, _normalize_english_locale

        for raw in ("", "en", "EN", "en-US", "en_GB", "EN-au", "en_ca"):
            self.assertEqual(_normalize_english_locale(raw), "en")

        def _doc(path: Path, body: str, h: str) -> SkillDoc:
            return SkillDoc(
                path=path,
                skill_dir=path.parent,
                host="workspace",
                raw_text=body,
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": "demo", "description": "Demo skill for English locale normalization."},
                frontmatter_raw="",
                body=body,
                body_start_line=5,
                line_count=10,
                word_count=35,
                est_tokens=50,
                frontmatter_est_tokens=15,
                content_hash=h,
            )

        docs = [
            _doc(Path("/repo/en_GB/demo/SKILL.md"), "British version words here.", "h1"),
            _doc(Path("/repo/en-US/demo/SKILL.md"), "American version words here.", "h2"),
            _doc(Path("/repo/root/demo/SKILL.md"), "Root version words here.", "h3"),
        ]
        findings: list = []
        groups = _check_drift_and_duplicates(docs, LintConfig(), findings)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0].entries), 3)
        self.assertEqual(len([f for f in findings if f.rule_id == "SL201"]), 1)

    def test_content_language_scripts_fences_homographs_and_thresholds(self) -> None:
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _LATIN_LANG_WORDS, _detect_content_language

        def _doc(desc: str, body: str) -> SkillDoc:
            return SkillDoc(
                path=Path("/repo/demo/SKILL.md"),
                skill_dir=Path("/repo/demo"),
                host="workspace",
                raw_text=f"{desc}\n{body}",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": "demo", "description": desc},
                frontmatter_raw="",
                body=body,
                body_start_line=5,
                line_count=20,
                word_count=30,
                est_tokens=50,
                frontmatter_est_tokens=15,
                content_hash="h",
            )

        # Japanese middle dot U+30FB must NOT trigger ja
        self.assertEqual(_detect_content_language(_doc("Bullet list", "・・・・・・・・")), "en")
        self.assertEqual(_detect_content_language(_doc("日本語の説明", "これはテスト用のスキルです。")), "ja")

        # Ukrainian letters -> uk; pure Russian -> ru
        self.assertEqual(
            _detect_content_language(_doc("Український опис", "Використовуйте цю навичку для перевірки файлів проєкту.")),
            "uk",
        )
        self.assertEqual(
            _detect_content_language(_doc("Русское описание", "Используйте этот навык для проверки файлов проекта.")),
            "ru",
        )

        # Arabic-Indic digits must NOT trigger ar; Arabic letters must trigger ar
        self.assertEqual(_detect_content_language(_doc("Digits only", "٠١٢٣٤٥٦٧٨٩٠١٢٣٤٥")), "en")
        self.assertEqual(
            _detect_content_language(_doc("وصف المهارة", "استخدم هذه المهارة للتحقق من ملفات المشروع.")),
            "ar",
        )

        # Fenced code block full of foreign keywords must be stripped
        code_fenced = (
            "English instructions for running tests.\n"
            "```text\n"
            "el los las una unos unas con sin pero porque cuando donde para por\n"
            "```\n"
        )
        self.assertEqual(_detect_content_language(_doc("Run tests cleanly with English docs.", code_fenced)), "en")

        # Removed homographs must not exist in any Latin language word set
        banned = {
            "file", "per", "come", "non", "del", "solo", "usa", "over", "door", "die",
            "al", "her", "var", "en", "ne", "ten", "den", "um", "her zaman",
        }
        for lang, words in _LATIN_LANG_WORDS.items():
            overlap = banned & words
            self.assertEqual(overlap, set(), f"Homographs still in {lang}: {overlap}")

        # Threshold best_hits >= max(5, 2 * en_hits)
        self.assertEqual(_detect_content_language(_doc("alpha", "der das und ist")), "en")  # 4 < 5
        self.assertEqual(
            _detect_content_language(_doc("the and for with", "der das und ist nicht ein")),
            "en",  # 6 < 2 * 4 = 8
        )
        self.assertEqual(
            _detect_content_language(_doc("the", "der das und ist nicht ein")),
            "de",  # 6 >= max(5, 2 * 1)
        )

    def test_sl201_untagged_bucketing_preserves_drift_and_splits_translations(self) -> None:
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_drift_and_duplicates

        def _doc(path: Path, desc: str, body: str, h: str) -> SkillDoc:
            return SkillDoc(
                path=path,
                skill_dir=path.parent,
                host="workspace",
                raw_text=f"{desc}\n{body}",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": "demo", "description": desc},
                frontmatter_raw="",
                body=body,
                body_start_line=5,
                line_count=20,
                word_count=30,
                est_tokens=50,
                frontmatter_est_tokens=15,
                content_hash=h,
            )

        # Drifted German draft (6 hits vs 4 hits, high Jaccard) MUST stay grouped and emit SL201
        de_v1 = _doc(Path("/a/demo/SKILL.md"), "alpha beta gamma", "der das und ist nicht ein delta epsilon", "de1")
        de_v2 = _doc(Path("/b/demo/SKILL.md"), "alpha beta gamma", "der das und ist delta epsilon zeta", "de2")
        f_drift: list = []
        _check_drift_and_duplicates([de_v1, de_v2], LintConfig(), f_drift)
        self.assertEqual(len([f for f in f_drift if f.rule_id == "SL201"]), 1)

        # Genuine German translation (hits >= 6, low Jaccard) vs English MUST split (no SL201)
        en_doc = _doc(
            Path("/en/demo/SKILL.md"),
            "Generate structured project reports and verify all output files.",
            "Use this skill when the user wants to build, check, and save project reports cleanly.",
            "en1",
        )
        de_full = _doc(
            Path("/de-copy/demo/SKILL.md"),
            "Verwenden Sie diese Fähigkeit, um Projektberichte zu erstellen und die Dateien zu prüfen.",
            "Wenn der Benutzer Berichte erstellen, lesen, schreiben und speichern muss, nutzen Sie diese Anweisungen.",
            "de-full",
        )
        f_trans: list = []
        _check_drift_and_duplicates([en_doc, de_full], LintConfig(), f_trans)
        self.assertEqual([f for f in f_trans if f.rule_id == "SL201"], [])

        # Two drifted German copies alongside English still emit SL201 for German drift
        de_full_2 = _doc(
            Path("/de-copy-2/demo/SKILL.md"),
            "Verwenden Sie diese Fähigkeit, um Projektberichte zu erstellen und die Dateien zu prüfen.",
            "Wenn der Benutzer Berichte erstellen, lesen, schreiben und speichern muss, nutzen Sie diese neuen Schritte.",
            "de-full-2",
        )
        f_de_drift: list = []
        _check_drift_and_duplicates([en_doc, de_full, de_full_2], LintConfig(), f_de_drift)
        self.assertEqual(len([f for f in f_de_drift if f.rule_id == "SL201"]), 1)

        # Ukrainian vs Russian non-Latin scripts must split (no SL201)
        uk_doc = _doc(
            Path("/a/demo/SKILL.md"),
            "Український опис",
            "Використовуйте цю навичку для перевірки файлів проєкту.",
            "uk1",
        )
        ru_doc = _doc(
            Path("/b/demo/SKILL.md"),
            "Русское описание",
            "Используйте этот навык для проверки файлов проекта.",
            "ru1",
        )
        f_slav: list = []
        _check_drift_and_duplicates([uk_doc, ru_doc], LintConfig(), f_slav)
        self.assertEqual([f for f in f_slav if f.rule_id == "SL201"], [])

    def test_sl301_epsilon_and_deterministic_term_tie_breaking(self) -> None:
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_competing_triggers

        def _doc(name: str, desc: str) -> SkillDoc:
            return SkillDoc(
                path=Path(f"/fake/{name}/SKILL.md"),
                skill_dir=Path(f"/fake/{name}"),
                host="workspace",
                raw_text="",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": name, "description": desc},
                frontmatter_raw="",
                body="word " * 30,
                body_start_line=5,
                line_count=40,
                word_count=30,
                est_tokens=50,
                frontmatter_est_tokens=15,
                content_hash=f"h-{name}",
            )

        # Identical weighted shared terms must sort alphabetically in shared_terms
        s1 = _doc("alpha", "zebra mango apple banana pipeline")
        s2 = _doc("beta", "banana apple mango zebra pipeline")
        pairs = _check_competing_triggers([s1, s2], LintConfig(overlap_threshold=0.30), [])
        self.assertEqual(len(pairs), 1)
        self.assertEqual(pairs[0].shared_terms, ["apple", "banana", "mango", "pipeline", "zebra"])

        # Epsilon tolerance: exact score just under threshold by 5e-13 must still match
        exact_score = pairs[0].score
        pairs_eps = _check_competing_triggers([s1, s2], LintConfig(overlap_threshold=exact_score + 5e-13), [])
        self.assertEqual(len(pairs_eps), 1)
        # Clearly above threshold must not match
        pairs_miss = _check_competing_triggers([s1, s2], LintConfig(overlap_threshold=exact_score + 1e-6), [])
        self.assertEqual(pairs_miss, [])

    def test_round2_locale_root_single_file_and_regional_tags(self) -> None:
        from skill_lint.rules import _LOCALE_STANDALONE_TAG_RE, _detect_locale_tag

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            es_skill = _write(
                base / "skills" / "es" / "foo" / "SKILL.md",
                "---\nname: foo\ndescription: Spanish-located copy with English text for root test.\n---\n" + _body(35) + "ES copy.\n",
            )
            en_skill = _write(
                base / "skills" / "en" / "foo" / "SKILL.md",
                "---\nname: foo\ndescription: English-located copy for root test.\n---\n" + _body(35) + "EN copy.\n",
            )
            nested_fr = _write(
                base / "skills" / "locales" / "french" / "bar" / "SKILL.md",
                "---\nname: bar\ndescription: Nested french container single-file test.\n---\n" + _body(35),
            )

            # Scanning locale dir directly preserves `es/`
            cfg = LintConfig()
            disc_dirs = discover([base / "skills" / "es", base / "skills" / "en"], scan_all=False, config=cfg)
            tags_dirs = {s.path: _detect_locale_tag(s.path, s.display_name, scan_root=s.scan_root) for s in disc_dirs.skills}
            self.assertEqual(tags_dirs[es_skill], "es")
            self.assertEqual(tags_dirs[en_skill], "en")
            rep_dirs = run_lint(disc_dirs, cfg)
            self.assertEqual([f for f in rep_dirs.findings if f.rule_id == "SL201"], [])

            # Single-file targets keep parent locale dir (and outer container for full names) visible
            disc_files = discover([es_skill, nested_fr], scan_all=False, config=cfg)
            tags_files = {s.path: _detect_locale_tag(s.path, s.display_name, scan_root=s.scan_root) for s in disc_files.skills}
            self.assertEqual(tags_files[es_skill], "es")
            self.assertEqual(tags_files[nested_fr], "fr")

        # Explicit regional tags recognized and normalized
        for folder, expected in (
            ("ru-RU", "ru"),
            ("ru_ru", "ru"),
            ("nl-NL", "nl"),
            ("nl_BE", "nl"),
            ("pl-PL", "pl"),
            ("uk_UA", "uk"),
            ("sv-SE", "sv"),
        ):
            self.assertEqual(
                _detect_locale_tag(Path(f"/repo/skills/{folder}/demo/SKILL.md"), "demo"),
                expected,
                f"Expected regional tag {folder} -> {expected}",
            )

        # Arbitrary suffixes must still be rejected by _LOCALE_STANDALONE_TAG_RE (and non-prefix dirs by _detect_locale_tag)
        for non_locale in ("ko-fi", "ru-custom", "nl-dev", "pl-test", "uk-gb", "sv-us"):
            self.assertIsNone(
                _LOCALE_STANDALONE_TAG_RE.fullmatch(non_locale),
                f"Unexpected standalone locale regex match for {non_locale}",
            )
        for non_locale in ("ru-custom", "nl-dev", "pl-test", "uk-gb", "sv-us"):
            self.assertEqual(
                _detect_locale_tag(Path(f"/repo/skills/{non_locale}/demo/SKILL.md"), "demo"),
                "",
                f"Unexpected locale match for {non_locale}",
            )
        self.assertEqual(_detect_locale_tag(Path("/repo/skills/ko-fi/SKILL.md"), "demo"), "")

    def test_round2_jaccard_path_tagged_en_threshold_kashida_and_choonpu(self) -> None:
        from skill_lint.models import SkillDoc
        from skill_lint.rules import _check_drift_and_duplicates, _detect_content_language

        def _doc(path: Path, desc: str, body: str, h: str) -> SkillDoc:
            return SkillDoc(
                path=path,
                skill_dir=path.parent,
                host="workspace",
                raw_text=f"{desc}\n{body}",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": "demo", "description": desc},
                frontmatter_raw="",
                body=body,
                body_start_line=5,
                line_count=20,
                word_count=30,
                est_tokens=50,
                frontmatter_est_tokens=15,
                content_hash=h,
            )

        # Japanese prolonged sound mark U+30FC counts; middle dot U+30FB still excluded
        self.assertEqual(_detect_content_language(_doc(Path("/a/demo/SKILL.md"), "Term", "データコー", "j1")), "ja")
        self.assertEqual(_detect_content_language(_doc(Path("/a/demo/SKILL.md"), "Dots", "ア・イ・ウ・エ", "j2")), "en")

        # Arabic tatweel/kashida U+0640 (Lm) must NOT trigger "ar"
        self.assertEqual(_detect_content_language(_doc(Path("/a/demo/SKILL.md"), "Sep", "\u0640" * 12, "a1")), "en")

        # 5-hit clean Spanish translation splits out from untagged English (hits >= 5)
        en_untagged = _doc(
            Path("/root/demo/SKILL.md"),
            "Generate structured project reports and verify all output files.",
            "Use this skill when the user wants to build, check, and save project reports.",
            "en-u",
        )
        es_five_hits = _doc(
            Path("/other/demo/SKILL.md"),
            "Crear proyecto, guardar informe, verificar.",
            "alpha beta gamma delta",
            "es-5",
        )
        self.assertEqual(_detect_content_language(es_five_hits), "es")
        f_es: list = []
        _check_drift_and_duplicates([en_untagged, es_five_hits], LintConfig(), f_es)
        self.assertEqual([f for f in f_es if f.rule_id == "SL201"], [])

        # Path-tagged en/ copy seeds en_token_sets so high-Jaccard untagged draft stays in "en" -> SL201
        en_path_tagged = _doc(
            Path("/repo/en/demo/SKILL.md"),
            "alpha beta gamma delta epsilon",
            "the and for with use",
            "en-pt",
        )
        de_high_jaccard = _doc(
            Path("/repo/other/demo/SKILL.md"),
            "alpha beta gamma delta epsilon",
            "der das und ist nicht ein",
            "de-hi",
        )
        f_jac: list = []
        _check_drift_and_duplicates([en_path_tagged, de_high_jaccard], LintConfig(), f_jac)
        self.assertEqual(len([f for f in f_jac if f.rule_id == "SL201"]), 1)

    def test_round4_symlink_locale_root_relative_target_short_circuit_and_choonpu_only(self) -> None:
        import os
        from unittest import mock
        from skill_lint.models import SkillDoc
        from skill_lint.rules import (
            _check_drift_and_duplicates,
            _detect_content_language,
            _relative_skill_path,
            _token_jaccard,
        )

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            # 1. Symlinked locale scan_root preserves `fr/` prefix when resolving target
            real_fr = base / "translations" / "french"
            example_skill = _write(
                real_fr / "example" / "SKILL.md",
                "---\nname: example\ndescription: Test skill for symlink locale root.\n---\n" + _body(35),
            )
            link_fr = base / "skills" / "fr"
            link_fr.parent.mkdir(parents=True, exist_ok=True)
            try:
                os.symlink(real_fr, link_fr, target_is_directory=True)
            except (OSError, NotImplementedError):
                pass
            else:
                rel = _relative_skill_path(example_skill.resolve(), link_fr)
                self.assertEqual(rel.parts[:2], ("fr", "example"))

            # 2. Bare single-component relative target (`skill-lint SKILL.md` inside skills/fr) keeps scan_root
            fr_bare = _write(
                base / "proj" / "skills" / "fr" / "SKILL.md",
                "---\nname: bare\ndescription: Single-component relative target test.\n---\n" + _body(35),
            )
            old_cwd = Path.cwd()
            try:
                os.chdir(fr_bare.parent)
                disc = discover([Path("SKILL.md")], scan_all=False, config=LintConfig())
                self.assertEqual(len(disc.skills), 1)
                self.assertIsNotNone(disc.skills[0].scan_root)
                self.assertEqual(_relative_skill_path(disc.skills[0].path, disc.skills[0].scan_root).parts[0], "fr")
            finally:
                os.chdir(old_cwd)

            # 2b. Relative path through a symlinked skill directory preserves dir name lexically
            ext_demo = base / "ext" / "demo"
            _write(
                ext_demo / "SKILL.md",
                "---\nname: demo\ndescription: External symlinked demo skill.\n---\n" + _body(35),
            )
            sym_skills = base / "sym_skills"
            sym_skills.mkdir(parents=True, exist_ok=True)
            sym_demo = sym_skills / "demo"
            try:
                os.symlink(ext_demo, sym_demo, target_is_directory=True)
            except (OSError, NotImplementedError):
                pass
            else:
                old_cwd = Path.cwd()
                try:
                    os.chdir(sym_skills)
                    rel_sym = _relative_skill_path(Path("demo/SKILL.md"), sym_skills)
                    self.assertEqual(rel_sym.parts, ("demo", "SKILL.md"))
                finally:
                    os.chdir(old_cwd)

            # 2c. Symlink loop RuntimeError on Python 3.9-3.12 is caught safely
            with mock.patch.object(Path, "resolve", side_effect=RuntimeError("Symlink loop")):
                outside = base / "outside" / "SKILL.md"
                self.assertEqual(_relative_skill_path(outside, sym_skills), outside)

            # 2d. `..` after a symlink uses resolved path so `fr/link/../example` keeps real `en/` locale
            demo_root = base / "dotdot_demo"
            en_sub = demo_root / "en" / "sub"
            en_sub.mkdir(parents=True, exist_ok=True)
            en_example = _write(
                demo_root / "en" / "example" / "SKILL.md",
                "---\nname: example\ndescription: Dotdot through symlink test.\n---\n" + _body(35),
            )
            fr_dir = demo_root / "fr"
            fr_dir.mkdir(parents=True, exist_ok=True)
            fr_link = fr_dir / "link"
            try:
                os.symlink(en_sub, fr_link, target_is_directory=True)
            except (OSError, NotImplementedError):
                pass
            else:
                dotdot_target = fr_link / ".." / "example" / "SKILL.md"
                disc_dd = discover([dotdot_target], scan_all=False, config=LintConfig())
                self.assertEqual(len(disc_dd.skills), 1)
                self.assertEqual(
                    _relative_skill_path(disc_dd.skills[0].path, disc_dd.skills[0].scan_root).parts[0],
                    "en",
                )
                self.assertEqual(disc_dd.skills[0].resolved_path, en_example.resolve())

            # 2e. `..` before a symlinked locale dir (`../work/fr/example/SKILL.md`) preserves `fr/`
            work_dir = base / "r7_work"
            shared_cat = base / "r7_shared" / "catalog"
            _write(
                shared_cat / "example" / "SKILL.md",
                "---\nname: example\ndescription: Dotdot before symlink test.\n---\n" + _body(35),
            )
            work_dir.mkdir(parents=True, exist_ok=True)
            work_fr = work_dir / "fr"
            try:
                os.symlink(shared_cat, work_fr, target_is_directory=True)
            except (OSError, NotImplementedError):
                pass
            else:
                old_cwd = Path.cwd()
                try:
                    os.chdir(work_dir)
                    disc_r7 = discover([Path("../r7_work/fr/example/SKILL.md")], scan_all=False, config=LintConfig())
                    self.assertEqual(len(disc_r7.skills), 1)
                    self.assertEqual(
                        _relative_skill_path(disc_r7.skills[0].path, disc_r7.skills[0].scan_root).parts[0],
                        "fr",
                    )
                finally:
                    os.chdir(old_cwd)

        # 3. Pure choonpu (U+30FC) divider line must NOT trigger Japanese
        sep_doc = SkillDoc(
            path=Path("/a/demo/SKILL.md"),
            skill_dir=Path("/a/demo"),
            host="workspace",
            raw_text="Divider\n" + "\u30fc" * 10,
            has_frontmatter=True,
            frontmatter_closed=True,
            frontmatter={"name": "demo", "description": "Divider test"},
            frontmatter_raw="",
            body="\u30fc" * 10,
            body_start_line=5,
            line_count=10,
            word_count=5,
            est_tokens=10,
            frontmatter_est_tokens=5,
            content_hash="sep1",
        )
        self.assertEqual(_detect_content_language(sep_doc), "en")

        # 4. all() short-circuits on first high-Jaccard English match
        def _fake_doc(idx: int, path_prefix: str) -> SkillDoc:
            return SkillDoc(
                path=Path(f"/{path_prefix}/demo-{idx}/SKILL.md"),
                skill_dir=Path(f"/{path_prefix}/demo-{idx}"),
                host="workspace",
                raw_text=f"body-{idx}",
                has_frontmatter=True,
                frontmatter_closed=True,
                frontmatter={"name": "demo", "description": "shared"},
                frontmatter_raw="",
                body="shared",
                body_start_line=5,
                line_count=10,
                word_count=5,
                est_tokens=10,
                frontmatter_est_tokens=5,
                content_hash=f"h-{path_prefix}-{idx}",
            )

        en_docs = [_fake_doc(i, "en") for i in range(20)]
        cand_docs = [_fake_doc(i, "other") for i in range(10)]
        shared_toks = frozenset({"shared"})

        def _fake_analyze(s: SkillDoc):
            if "/en/" in s.path.as_posix():
                return ("en", 5, False, shared_toks)
            return ("fr", 5, False, shared_toks)

        with mock.patch("skill_lint.rules._analyze_content_language", side_effect=_fake_analyze), \
             mock.patch("skill_lint.rules._token_jaccard", wraps=_token_jaccard) as jac_spy:
            findings: list = []
            _check_drift_and_duplicates(en_docs + cand_docs, LintConfig(), findings)
            self.assertEqual(jac_spy.call_count, 10)  # 1 per candidate, not 10 * 20 = 200


if __name__ == "__main__":
    unittest.main()
