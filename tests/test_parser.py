"""Unit tests for the zero-dependency frontmatter and Markdown parser."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from skill_lint.parser import (
    content_sha256,
    estimate_tokens,
    parse_simple_yaml,
    parse_skill_file,
    split_frontmatter,
    strip_fenced_code_blocks_preserve_lines,
)


class TestParser(unittest.TestCase):
    def test_split_frontmatter_standard_and_bom_crlf(self) -> None:
        raw = "\ufeff---\r\nname: demo-skill\r\ndescription: A useful demo skill for testing.\r\n---\r\n# Heading\r\nBody text.\r\n"
        has_fm, closed, fm_raw, body, body_line = split_frontmatter(raw)
        self.assertTrue(has_fm)
        self.assertTrue(closed)
        self.assertIn("name: demo-skill", fm_raw)
        self.assertTrue(body.startswith("# Heading"))
        self.assertEqual(body_line, 5)

    def test_split_frontmatter_missing_and_unclosed(self) -> None:
        has_fm, closed, _, _, _ = split_frontmatter("# No frontmatter here\n")
        self.assertFalse(has_fm)
        self.assertFalse(closed)

        has_fm2, closed2, _, _, _ = split_frontmatter("---\nname: oops\n# forgot to close\n")
        self.assertTrue(has_fm2)
        self.assertFalse(closed2)

    def test_yaml_folded_and_literal_block_scalars(self) -> None:
        yaml_text = (
            "name: video-studio\n"
            "description: >-\n"
            "  End-to-end local video pipeline\n"
            "  with captions and thumbnails.\n"
            "notes: |\n"
            "  line one\n"
            "  line two\n"
        )
        parsed = parse_simple_yaml(yaml_text)
        self.assertEqual(parsed["name"], "video-studio")
        self.assertEqual(
            parsed["description"],
            "End-to-end local video pipeline with captions and thumbnails.",
        )
        self.assertEqual(parsed["notes"], "line one\nline two")

    def test_yaml_quoted_lists_and_nested_dict(self) -> None:
        yaml_text = (
            'name: "quoted-skill" # inline comment\n'
            "description: 'Use when ''testing'' single quotes and colons: ok.'\n"
            "tags: [alpha, beta, \"gamma\"]\n"
            "metadata:\n"
            "  author: jdoe\n"
            "  version: 1.0\n"
            "items:\n"
            "  - first\n"
            "  - second\n"
        )
        parsed = parse_simple_yaml(yaml_text)
        self.assertEqual(parsed["name"], "quoted-skill")
        self.assertEqual(parsed["description"], "Use when 'testing' single quotes and colons: ok.")
        self.assertEqual(parsed["tags"], ["alpha", "beta", "gamma"])
        self.assertEqual(parsed["metadata"], {"author": "jdoe", "version": "1.0"})
        self.assertEqual(parsed["items"], ["first", "second"])

    def test_content_hash_ignores_crlf_differences(self) -> None:
        lf = "---\nname: a\n---\nHello world\n"
        crlf = "---\r\nname: a\r\n---\r\nHello world\r\n\r\n"
        self.assertEqual(content_sha256(lf), content_sha256(crlf))

    def test_strip_fenced_code_blocks_preserves_line_numbers(self) -> None:
        md = "line 1\n```python\nsecret = 'ignored'\n[bad](missing.md)\n```\nline 6\n"
        cleaned = strip_fenced_code_blocks_preserve_lines(md)
        lines = cleaned.split("\n")
        self.assertEqual(len(lines), len(md.split("\n")))
        self.assertEqual(lines[0], "line 1")
        self.assertEqual(lines[2], "")
        self.assertEqual(lines[3], "")
        self.assertEqual(lines[5], "line 6")

    def test_estimate_tokens_and_parse_skill_file(self) -> None:
        self.assertEqual(estimate_tokens(""), 0)
        self.assertGreater(estimate_tokens("Hello world from skill-lint."), 4)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "demo" / "SKILL.md"
            p.parent.mkdir(parents=True)
            p.write_text(
                "---\nname: demo\ndescription: Build and verify widget configurations cleanly.\n---\n\n# Demo\n\n"
                + ("word " * 40),
                encoding="utf-8",
            )
            doc = parse_skill_file(p, "workspace")
            self.assertEqual(doc.name, "demo")
            self.assertEqual(doc.word_count, 42)
            self.assertGreater(doc.frontmatter_est_tokens, 0)


if __name__ == "__main__":
    unittest.main()
