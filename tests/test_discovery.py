"""Unit tests for multi-host skill and instruction discovery."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

from skill_lint.config import LintConfig
from skill_lint.discovery import discover


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


VALID_SKILL = (
    "---\n"
    "name: {name}\n"
    "description: Handle {name} operations reliably when requested by the user.\n"
    "---\n\n"
    "# {name}\n\n"
    "Follow these steps carefully to complete the workflow and verify every output cleanly before finishing.\n"
    "Check edge cases, confirm inputs exist, and report a clear summary with file paths.\n"
)


class TestDiscovery(unittest.TestCase):
    def test_home_multi_host_discovery_and_system_toggle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            # Antigravity
            _write(home / ".gemini" / "config" / "skills" / "video-helper" / "SKILL.md", VALID_SKILL.format(name="video-helper"))
            _write(home / ".gemini" / "config" / "GEMINI.md", "# Global Gemini Rules\nKeep output concise.\n")
            # Claude local + synced
            _write(home / ".claude" / "skills" / "intake" / "SKILL.md", VALID_SKILL.format(name="intake"))
            _write(
                home / ".claude" / "skills" / "synced" / "ws-uuid-123" / "blog-writer" / "SKILL.md",
                VALID_SKILL.format(name="blog-writer"),
            )
            _write(home / ".claude" / "CLAUDE.md", "# Global Claude Rules\n")
            # Codex user + .system
            _write(home / ".codex" / "skills" / "intake" / "SKILL.md", VALID_SKILL.format(name="intake"))
            _write(home / ".codex" / "skills" / ".system" / "builtin-tool" / "SKILL.md", VALID_SKILL.format(name="builtin-tool"))
            _write(home / ".codex" / "AGENTS.md", "# Global Codex Rules\n")
            # Shared .agents with misnamed skill file
            _write(home / ".agents" / "skills" / "coach" / "ai-coach-SKILL.md", VALID_SKILL.format(name="ai-coach"))

            cfg = LintConfig(include_system=False)
            res = discover([], scan_all=True, config=cfg, home=home)

            hosts = sorted(s.host for s in res.skills)
            self.assertEqual(hosts, ["antigravity", "claude", "claude-synced", "codex"])
            self.assertEqual(len(res.instructions), 3)
            self.assertEqual(len(res.misnamed_dirs), 1)
            self.assertEqual(res.misnamed_dirs[0].skill_dir.name, "coach")
            self.assertEqual(res.misnamed_dirs[0].candidates, ["ai-coach-SKILL.md"])

            # Enabling include_system picks up .codex/skills/.system/builtin-tool
            cfg_sys = LintConfig(include_system=True)
            res_sys = discover([], scan_all=True, config=cfg_sys, home=home)
            self.assertEqual(len(res_sys.skills), 5)
            self.assertTrue(any(s.name == "builtin-tool" and s.is_system for s in res_sys.skills))

    def test_workspace_discovery_and_deduplication(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "my-repo"
            _write(repo / "CLAUDE.md", "# Claude rules\n")
            _write(repo / "AGENTS.md", "# Codex rules\n")
            _write(repo / "skills" / "deploy-check" / "SKILL.md", VALID_SKILL.format(name="deploy-check"))

            cfg = LintConfig()
            # Passing both repo root and nested skills/ should NOT duplicate findings
            res = discover([repo, repo / "skills"], scan_all=False, config=cfg)
            self.assertEqual(len(res.skills), 1)
            self.assertEqual(len(res.instructions), 2)

    def test_junction_symlink_traversal_and_no_false_sl007(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            real_skill = base / "real" / "alpha"
            _write(real_skill / "SKILL.md", VALID_SKILL.format(name="alpha"))
            _write(real_skill / "references" / "guide.md", "# Guide\n")

            skills_root = base / "skills"
            skills_root.mkdir()
            link_path = skills_root / "alpha"
            linked = False
            try:
                os.symlink(real_skill, link_path, target_is_directory=True)
                linked = True
            except OSError:
                if sys.platform == "win32":
                    import _winapi

                    _winapi.CreateJunction(str(real_skill), str(link_path))
                    linked = True

            if not linked:
                self.skipTest("OS does not allow directory symlinks or junctions")

            # Scanning both real_skill parent and symlinked skills_root must not emit SL007 ("found: SKILL.md")
            cfg = LintConfig()
            res = discover([base / "real", skills_root], scan_all=False, config=cfg)
            self.assertEqual(len(res.skills), 1)
            self.assertEqual(res.misnamed_dirs, [])

            # Also verify symlinked directory loop guard terminates cleanly
            loop_link = real_skill / "loop"
            try:
                os.symlink(base, loop_link, target_is_directory=True)
            except OSError:
                if sys.platform == "win32":
                    import _winapi

                    _winapi.CreateJunction(str(base), str(loop_link))
            res_loop = discover([skills_root], scan_all=False, config=cfg)
            self.assertEqual(len(res_loop.skills), 1)
            self.assertEqual(res_loop.misnamed_dirs, [])

    def test_direct_mcp_json_and_relative_dot_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            mcp_file = base / ".mcp.json"
            mcp_file.write_text(
                json.dumps(
                    {
                        "mcpServers": {
                            "demo": {
                                "command": "npx",
                                "env": {"API_KEY": "literal_secret_value_123456"},
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            disc_mcp = discover([mcp_file], scan_all=False, config=LintConfig())
            self.assertEqual(len(disc_mcp.mcp_configs), 1)
            self.assertEqual(len(disc_mcp.instructions), 0)

            # Relative `.` and `SKILL.md` should resolve skill_dir.name cleanly (no false SL003)
            skill_dir = base / "my-skill"
            _write(skill_dir / "SKILL.md", VALID_SKILL.format(name="my-skill"))
            old_cwd = os.getcwd()
            try:
                os.chdir(skill_dir)
                disc_dot = discover([Path(".")], scan_all=False, config=LintConfig())
                disc_file = discover([Path("SKILL.md")], scan_all=False, config=LintConfig())
                self.assertEqual(disc_dot.skills[0].skill_dir.name, "my-skill")
                self.assertEqual(disc_file.skills[0].skill_dir.name, "my-skill")
            finally:
                os.chdir(old_cwd)

    def test_config_explicit_missing_bom_and_glob_ignore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            with self.assertRaises(ValueError):
                LintConfig.load(config_path=base / "missing.json")

            cfg_file = base / ".skill-lint.json"
            cfg_file.write_text(
                json.dumps({"ignore_paths": ["**/vendor/*", "*.archived"]}),
                encoding="utf-8-sig",
            )
            cfg = LintConfig.load(config_path=cfg_file)
            self.assertTrue(cfg.is_ignored_path(base / "pkg" / "vendor" / "foo" / "SKILL.md"))
            self.assertTrue(cfg.is_ignored_path(base / "old.archived"))
            self.assertFalse(cfg.is_ignored_path(base / "skills" / "active" / "SKILL.md"))

    def test_misnamed_child_skips_valid_skill_md_even_when_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            skills_root = Path(tmp) / "skills"
            _write(skills_root / "kept" / "SKILL.md", VALID_SKILL.format(name="kept"))
            _write(skills_root / "kept" / "README.md", "# Notes\n")
            cfg = LintConfig(ignore_paths=["kept/SKILL.md"])
            res = discover([skills_root], scan_all=False, config=cfg)
            self.assertEqual(res.misnamed_dirs, [])


if __name__ == "__main__":
    unittest.main()
