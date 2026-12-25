"""Integration tests for CLI flags, exit codes, output formatters, and self-dogfooding."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from skill_lint.cli import main


class TestCLIAndFormatters(unittest.TestCase):
    def test_list_rules_flag(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["--list-rules"])
        self.assertEqual(code, 0)
        out = buf.getvalue()
        self.assertIn("SL001", out)
        self.assertIn("SL404", out)

    def test_dogfood_this_repository_passes_strict(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main([str(repo_root), "--strict", "--no-color"])
        self.assertEqual(code, 0, f"Repo failed self-lint:\n{buf.getvalue()}")
        self.assertIn("[PASS]", buf.getvalue())

    def test_json_and_markdown_outputs_and_strict_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            skill_file = root / "skills" / "demo-warn" / "SKILL.md"
            skill_file.parent.mkdir(parents=True)
            skill_file.write_text(
                "---\nname: demo-warn\ndescription: Short.\n---\n" + ("word " * 35),
                encoding="utf-8",
            )

            # Without --strict: warning only -> exit 0
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main([str(root), "--format", "json"])
            self.assertEqual(code, 0)
            payload = json.loads(buf.getvalue())
            self.assertEqual(payload["summary"]["errors"], 0)
            self.assertEqual(payload["summary"]["warnings"], 1)

            # With --strict: warning -> exit 1
            md_out = root / "audit.md"
            code_strict = main([str(root), "--strict", "--format", "markdown", "--output", str(md_out)])
            self.assertEqual(code_strict, 1)
            md_text = md_out.read_text(encoding="utf-8")
            self.assertIn("# AI Harness Audit Report (`skill-lint`)", md_text)
            self.assertIn("Proposed Change Register", md_text)
            self.assertIn("SL005", md_text)

            # With --ignore SL005: passes --strict!
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                code_ignored = main([str(root), "--strict", "--ignore", "SL005", "--no-color"])
            self.assertEqual(code_ignored, 0)

            # With --min-score 99 (warning drops score to 96) -> fails with exit 1!
            buf3 = io.StringIO()
            with redirect_stdout(buf3):
                code_score = main([str(root), "--min-score", "99", "--no-color"])
            self.assertEqual(code_score, 1)

    def test_action_yml_inline_python_compiles_cleanly(self) -> None:
        import textwrap

        action_path = Path(__file__).resolve().parent.parent / "action.yml"
        text = action_path.read_text(encoding="utf-8")
        marker_start = "<<'PYEOF'\n"
        marker_end = "\n        PYEOF"
        self.assertIn(marker_start, text)
        self.assertIn(marker_end, text)
        block = text.split(marker_start, 1)[1].split(marker_end, 1)[0]
        py_src = textwrap.dedent(block)
        compile(py_src, "action.yml", "exec")


if __name__ == "__main__":
    unittest.main()
