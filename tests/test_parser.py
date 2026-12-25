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
    validate_strict_yaml,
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

    def test_yaml_indent_zero_list_plain_multiline_and_tricky_scalars(self) -> None:
        y_list = (
            "name: demo-tools\n"
            "description: Valid description for indent zero block list.\n"
            "tools:\n"
            "- bash\n"
            "- read\n"
        )
        self.assertEqual(validate_strict_yaml(y_list), [])
        self.assertEqual(parse_simple_yaml(y_list)["tools"], ["bash", "read"])

        y_plain = (
            "name: plain-desc\n"
            "description:\n"
            "  First line of description.\n"
            "  https://example.com/docs second line.\n"
        )
        self.assertEqual(validate_strict_yaml(y_plain), [])
        self.assertEqual(
            parse_simple_yaml(y_plain)["description"],
            "First line of description. https://example.com/docs second line.",
        )

        y_block = (
            "name: block-opts\n"
            "description: >2- # note\n"
            "  Folded line one\n"
            "  Folded line two\n"
            "notes: |2 # literal note\n"
            "  alpha\n"
            "  beta\n"
        )
        self.assertEqual(validate_strict_yaml(y_block), [])
        parsed_block = parse_simple_yaml(y_block)
        self.assertEqual(parsed_block["description"], "Folded line one Folded line two")
        self.assertEqual(parsed_block["notes"], "alpha\nbeta")

        y_mq = 'name: multi-q\ndescription: "Line one\n  line two" # comment\n'
        self.assertEqual(validate_strict_yaml(y_mq), [])
        self.assertEqual(parse_simple_yaml(y_mq)["description"], "Line one line two")

        y_msq = "name: multi-sq\ndescription: 'Line one\n  line two'\n"
        self.assertEqual(validate_strict_yaml(y_msq), [])
        self.assertEqual(parse_simple_yaml(y_msq)["description"], "Line one line two")

        # Comment inside quotes must not be stripped
        y_hash = 'name: hash-test # trailing\ndescription: "Keep # inside quotes" # outside\n'
        self.assertEqual(validate_strict_yaml(y_hash), [])
        self.assertEqual(parse_simple_yaml(y_hash)["description"], "Keep # inside quotes")

        # Tab indentation detected before indent == 0 break
        y_tab = "name: tab-test\ndescription:\n\tbad indent\n"
        self.assertTrue(validate_strict_yaml(y_tab))

        # Key:value missing space after colon must be flagged
        y_nospace = "name:foo\ndescription: Valid description.\n"
        self.assertTrue(validate_strict_yaml(y_nospace))

        # Inline triple-backtick code span must not swallow the rest of the document
        md = "```inline```\n[broken](references/missing.md)\n"
        self.assertEqual(strip_fenced_code_blocks_preserve_lines(md), md)

    def test_yaml_cross_check_with_pyyaml_if_installed(self) -> None:
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed")

        cases = [
            "name: a\ndescription: ok desc\ntools:\n- x\n- y\n",
            "name: b\ndescription:\n  Plain line one.\n  Plain line two.\n",
            "name: c\ndescription: >- # comment\n  One\n  Two\n",
            "name: d\ndescription: |2\n  L1\n  L2\n",
            'name: e\ndescription: "Multi\n  line"\n',
            "name: f\ndescription: 'Multi\n  line'\n",
            "name: g\ndescription:\n  See https://example.com/path for details.\n",
            "name: h\ndescription: ok desc\ntools: # note\n- one\n",
            "name:bad\ndescription: ok desc\n",
            "name: tab\ndescription:\n\tbad\n",
            'name: unclosed\ndescription: "missing end\n',
        ]
        for ytxt in cases:
            errs = validate_strict_yaml(ytxt)
            try:
                yaml.safe_load(ytxt)
                py_valid = True
            except yaml.YAMLError:
                py_valid = False
            self.assertEqual(len(errs) == 0, py_valid, f"Verdict mismatch on:\n{ytxt}\nerrs={errs}")


if __name__ == "__main__":
    unittest.main()
