"""Unit tests for multi-host skill and instruction discovery."""

from __future__ import annotations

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


if __name__ == "__main__":
    unittest.main()
