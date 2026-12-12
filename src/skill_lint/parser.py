"""Zero-dependency SKILL.md frontmatter parser and Markdown analysis helpers."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from skill_lint.models import InstructionDoc, SkillDoc

_FRONTMATTER_OPEN = re.compile(r"^\ufeff?---[ \t]*$")
_FRONTMATTER_CLOSE = re.compile(r"^(?:---|\.\.\.)[ \t]*$")
_KEY_VAL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:\s*(.*)$")
_FENCE_RE = re.compile(r"^[ \t]*(`{3,}|~{3,})")


def normalize_newlines(text: str) -> str:
    """Normalize CRLF/CR to LF and strip leading UTF-8 BOM."""
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n")


def estimate_tokens(text: str) -> int:
    """Estimate LLM token count without external tokenizers.

    Combines word-based (1.33 tok/word) and char-based (4 chars/tok) heuristics,
    which stays within ~5-10% of modern BPE tokenizers on Markdown + code.
    """
    stripped = text.strip()
    if not stripped:
        return 0
    words = len(stripped.split())
    chars = len(stripped)
    return max(1, round((words * 1.33 + chars / 4.0) / 2.0))


def content_sha256(text: str) -> str:
    """Compute SHA-256 over newline-normalized text (ignores trailing whitespace)."""
    norm = normalize_newlines(text).strip()
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def _unquote_scalar(val: str) -> str:
    """Strip inline YAML comment (outside quotes) and unquote single/double-quoted scalars."""
    s = val.strip()
    if not s:
        return ""
    if s[0] == '"':
        # Find matching unescaped closing quote
        out: list[str] = []
        i = 1
        while i < len(s):
            ch = s[i]
            if ch == "\\" and i + 1 < len(s):
                nxt = s[i + 1]
                escape_map = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\"}
                out.append(escape_map.get(nxt, nxt))
                i += 2
                continue
            if ch == '"':
                return "".join(out)
            out.append(ch)
            i += 1
        return "".join(out)
    if s[0] == "'":
        # YAML single-quoted string: '' escapes a literal '
        out = []
        i = 1
        while i < len(s):
            if s[i] == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                return "".join(out)
            out.append(s[i])
            i += 1
        return "".join(out)

    # Unquoted scalar: remove trailing `# comment` preceded by whitespace
    comment_idx = s.find(" #")
    if comment_idx != -1:
        s = s[:comment_idx].rstrip()
    return s


def _parse_inline_list(val: str) -> list[str]:
    inner = val.strip()[1:-1].strip()
    if not inner:
        return []
    items: list[str] = []
    cur: list[str] = []
    quote: str | None = None
    for ch in inner:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
        elif ch in ('"', "'"):
            quote = ch
            cur.append(ch)
        elif ch == ",":
            item = _unquote_scalar("".join(cur))
            if item:
                items.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = _unquote_scalar("".join(cur))
    if tail:
        items.append(tail)
    return items


def parse_simple_yaml(yaml_text: str) -> dict[str, Any]:
    """Parse common YAML frontmatter subset without PyYAML.

    Supports:
    - Plain, single-quoted, and double-quoted scalars
    - Block scalars (`>`, `>-`, `>+`, `|`, `|-`, `|+`)
    - Multiline plain continuation lines
    - Inline lists (`[a, b]`) and block lists (`- item`)
    - One-level nested mappings (`metadata:\\n  author: ...`)
    """
    result: dict[str, Any] = {}
    lines = normalize_newlines(yaml_text).split("\n")
    idx = 0
    total = len(lines)

    while idx < total:
        raw_line = lines[idx]
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent > 0:
            # Stray indented line outside a key context; skip safely
            idx += 1
            continue

        match = _KEY_VAL_RE.match(raw_line)
        if not match:
            idx += 1
            continue

        key = match.group(1)
        val_part = match.group(2).strip()
        idx += 1

        # Case 1: Block scalar (`>`, `>-`, `>+`, `|`, `|-`, `|+`)
        if val_part in (">", ">-", ">+", "|", "|-", "|+"):
            is_folded = val_part.startswith(">")
            block_lines: list[str] = []
            block_indent: int | None = None
            while idx < total:
                nxt = lines[idx]
                if not nxt.strip():
                    block_lines.append("")
                    idx += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0:
                    break
                if block_indent is None:
                    block_indent = nxt_indent
                cut = min(block_indent, nxt_indent)
                block_lines.append(nxt[cut:])
                idx += 1

            # Trim trailing empty lines for strip/clip modes
            while block_lines and block_lines[-1] == "":
                block_lines.pop()

            if is_folded:
                paragraphs: list[str] = []
                buf: list[str] = []
                for bl in block_lines:
                    if bl == "":
                        if buf:
                            paragraphs.append(" ".join(buf))
                            buf = []
                    else:
                        buf.append(bl.strip())
                if buf:
                    paragraphs.append(" ".join(buf))
                result[key] = "\n\n".join(paragraphs)
            else:
                result[key] = "\n".join(block_lines)
            continue

        # Case 2: Empty value -> nested list, nested dict, or empty scalar
        if val_part == "":
            nested_list: list[str] = []
            nested_dict: dict[str, str] = {}
            while idx < total:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("#"):
                    idx += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0:
                    break
                if nxt_stripped.startswith("- "):
                    nested_list.append(_unquote_scalar(nxt_stripped[2:]))
                else:
                    sub_match = _KEY_VAL_RE.match(nxt_stripped)
                    if sub_match:
                        nested_dict[sub_match.group(1)] = _unquote_scalar(sub_match.group(2))
                idx += 1
            if nested_list:
                result[key] = nested_list
            elif nested_dict:
                result[key] = nested_dict
            else:
                result[key] = ""
            continue

        # Case 3: Inline list `[a, b]`
        if val_part.startswith("[") and val_part.endswith("]"):
            result[key] = _parse_inline_list(val_part)
            continue

        # Case 4: Inline scalar (possibly followed by indented continuation lines for plain scalars)
        is_quoted = (val_part.startswith('"') and val_part.endswith('"') and len(val_part) >= 2) or (
            val_part.startswith("'") and val_part.endswith("'") and len(val_part) >= 2
        )
        value = _unquote_scalar(val_part)
        if not is_quoted:
            cont_parts = [value]
            while idx < total:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped:
                    break
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0:
                    break
                if nxt_stripped.startswith("- ") or _KEY_VAL_RE.match(nxt_stripped):
                    break
                cont_parts.append(nxt_stripped)
                idx += 1
            value = " ".join(p for p in cont_parts if p)
        result[key] = value

    return result


def validate_strict_yaml(yaml_text: str) -> list[tuple[int, str]]:
    """Detect common YAML 1.2 syntax traps that crash strict host parsers (Go yaml.v3 / PyYAML / js-yaml).

    Returns list of `(1-based frontmatter line offset, error_message)`.
    """
    errors: list[tuple[int, str]] = []
    lines = normalize_newlines(yaml_text).split("\n")
    idx = 0
    total = len(lines)

    while idx < total:
        raw_line = lines[idx]
        line_no = idx + 1
        stripped = raw_line.strip()

        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        # YAML 1.2 forbids tabs for indentation
        leading_ws = raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]
        if "\t" in leading_ws:
            errors.append((line_no, "Tab character used for YAML indentation (use spaces only)."))
            idx += 1
            continue

        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent > 0:
            idx += 1
            continue

        match = _KEY_VAL_RE.match(raw_line)
        if not match:
            errors.append((line_no, f"Invalid top-level YAML line (expected `key: value`): {stripped[:60]}"))
            idx += 1
            continue

        key = match.group(1)
        val_part = match.group(2).strip()
        idx += 1

        # Block scalar: skip its indented body lines (free-form text is valid inside block scalars)
        if val_part in (">", ">-", ">+", "|", "|-", "|+"):
            while idx < total:
                nxt = lines[idx]
                if not nxt.strip():
                    idx += 1
                    continue
                if len(nxt) - len(nxt.lstrip(" ")) == 0:
                    break
                if "\t" in nxt[: len(nxt) - len(nxt.lstrip(" \t"))]:
                    errors.append((idx + 1, "Tab character used for YAML indentation inside block scalar."))
                idx += 1
            continue

        if not val_part:
            # Nested list or mapping block
            while idx < total:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("#"):
                    idx += 1
                    continue
                if len(nxt) - len(nxt.lstrip(" ")) == 0:
                    break
                if "\t" in nxt[: len(nxt) - len(nxt.lstrip(" \t"))]:
                    errors.append((idx + 1, "Tab character used for YAML indentation."))
                idx += 1
            continue

        # Quoted scalar checks (verify balanced closing quote on line)
        if val_part[0] == '"':
            # Find unescaped closing quote
            closed = False
            i = 1
            while i < len(val_part):
                if val_part[i] == "\\":
                    i += 2
                    continue
                if val_part[i] == '"':
                    rest = val_part[i + 1 :].strip()
                    if not rest or rest.startswith("#"):
                        closed = True
                    else:
                        errors.append(
                            (line_no, f"Unexpected trailing characters after closing quote in `{key}`: {rest[:40]}")
                        )
                        closed = True
                    break
                i += 1
            if not closed:
                errors.append((line_no, f"Unclosed double-quoted string in `{key}`."))
            continue

        if val_part[0] == "'":
            closed = False
            i = 1
            while i < len(val_part):
                if val_part[i] == "'":
                    if i + 1 < len(val_part) and val_part[i + 1] == "'":
                        i += 2
                        continue
                    rest = val_part[i + 1 :].strip()
                    if not rest or rest.startswith("#"):
                        closed = True
                    else:
                        errors.append(
                            (line_no, f"Unexpected trailing characters after closing single quote in `{key}`: {rest[:40]}")
                        )
                        closed = True
                    break
                i += 1
            if not closed:
                errors.append((line_no, f"Unclosed single-quoted string in `{key}`."))
            continue

        # Strip inline `# comment` preceded by whitespace for unquoted checks
        unquoted = val_part
        c_idx = unquoted.find(" #")
        if c_idx != -1:
            unquoted = unquoted[:c_idx].rstrip()

        # Unquoted flow sequence/mapping starting with `[` or `{` must close cleanly at end
        if unquoted.startswith("[") and not unquoted.endswith("]"):
            errors.append(
                (
                    line_no,
                    f"Unquoted value for `{key}` starts with `[` (YAML flow sequence) followed by trailing text; quote the entire value.",
                )
            )
            continue
        if unquoted.startswith("{") and not unquoted.endswith("}"):
            errors.append(
                (
                    line_no,
                    f"Unquoted value for `{key}` starts with `{{` (YAML flow mapping) followed by trailing text; quote the entire value.",
                )
            )
            continue

        # Reserved YAML leading indicators on unquoted scalars
        if unquoted[0] in ("*", "&", "@", "`", "%"):
            errors.append(
                (
                    line_no,
                    f"Unquoted value for `{key}` starts with reserved YAML indicator `{unquoted[0]}`; quote the value.",
                )
            )
            continue

        # Unquoted `: ` (colon + space) inside plain scalar causes strict YAML mapping errors
        if not (unquoted.startswith("[") and unquoted.endswith("]")) and not (
            unquoted.startswith("{") and unquoted.endswith("}")
        ):
            if ": " in unquoted or unquoted.endswith(":"):
                errors.append(
                    (
                        line_no,
                        f"Unquoted colon (`: `) in `{key}` breaks strict YAML parsers; wrap the value in quotes or use a block scalar (`>-`).",
                    )
                )

    return errors


def split_frontmatter(raw_text: str) -> tuple[bool, bool, str, str, int]:
    """Split a Markdown file into YAML frontmatter and body.

    Returns:
        (has_frontmatter, frontmatter_closed, frontmatter_raw, body, body_start_line)
    """
    norm = normalize_newlines(raw_text)
    lines = norm.split("\n")
    if not lines or not _FRONTMATTER_OPEN.match(lines[0]):
        return False, False, "", norm, 1

    for i in range(1, len(lines)):
        if _FRONTMATTER_CLOSE.match(lines[i]):
            fm_raw = "\n".join(lines[1:i])
            body = "\n".join(lines[i + 1 :])
            return True, True, fm_raw, body, i + 2

    # Opening `---` found, but never closed
    return True, False, "\n".join(lines[1:]), "", len(lines) + 1


def strip_fenced_code_blocks_preserve_lines(markdown_text: str) -> str:
    """Replace lines inside fenced code blocks with empty lines, preserving line numbers."""
    lines = normalize_newlines(markdown_text).split("\n")
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0

    for line in lines:
        m = _FENCE_RE.match(line)
        if not in_fence:
            if m:
                marker = m.group(1)
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
                out.append("")
            else:
                out.append(line)
        else:
            out.append("")
            if m:
                marker = m.group(1)
                if marker[0] == fence_char and len(marker) >= fence_len and line.strip() == marker:
                    in_fence = False
                    fence_char = ""
                    fence_len = 0
    return "\n".join(out)


def parse_skill_file(
    path: Path,
    host: str,
    *,
    is_system: bool = False,
    actual_filename: str | None = None,
) -> SkillDoc:
    """Read and parse a SKILL.md file into a SkillDoc."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    norm = normalize_newlines(raw_text)
    has_fm, fm_closed, fm_raw, body, body_start_line = split_frontmatter(norm)
    fm_dict = parse_simple_yaml(fm_raw) if (has_fm and fm_closed) else {}
    yaml_errors = validate_strict_yaml(fm_raw) if (has_fm and fm_closed) else []

    line_count = len(norm.split("\n")) if norm else 0
    word_count = len(body.split())
    est_tokens = estimate_tokens(body)
    fm_meta_str = f"{fm_dict.get('name', '')} {fm_dict.get('description', '')}".strip()
    fm_tokens = estimate_tokens(fm_meta_str) if fm_meta_str else estimate_tokens(fm_raw)

    return SkillDoc(
        path=path,
        skill_dir=path.parent,
        host=host,
        raw_text=norm,
        has_frontmatter=has_fm,
        frontmatter_closed=fm_closed,
        frontmatter=fm_dict,
        frontmatter_raw=fm_raw,
        body=body,
        body_start_line=body_start_line,
        line_count=line_count,
        word_count=word_count,
        est_tokens=est_tokens,
        frontmatter_est_tokens=fm_tokens,
        content_hash=content_sha256(norm),
        is_system=is_system,
        actual_filename=actual_filename or path.name,
        yaml_errors=yaml_errors,
    )


def parse_instruction_file(
    path: Path,
    host: str,
    scope: str,
) -> InstructionDoc:
    """Read and parse an always-loaded instruction file (CLAUDE.md, AGENTS.md, GEMINI.md)."""
    raw_text = path.read_text(encoding="utf-8", errors="replace")
    norm = normalize_newlines(raw_text)
    line_count = len(norm.split("\n")) if norm else 0
    word_count = len(norm.split())
    est_tokens = estimate_tokens(norm)

    typed_scope = "global" if scope == "global" else "workspace"
    return InstructionDoc(
        path=path,
        host=host,
        scope=typed_scope,
        raw_text=norm,
        line_count=line_count,
        word_count=word_count,
        est_tokens=est_tokens,
        content_hash=content_sha256(norm),
    )
