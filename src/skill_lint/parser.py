"""Zero-dependency SKILL.md frontmatter parser and Markdown analysis helpers."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from skill_lint.models import InstructionDoc, SkillDoc

_FRONTMATTER_OPEN = re.compile(r"^\ufeff?---[ \t]*$")
_FRONTMATTER_CLOSE = re.compile(r"^(?:---|\.\.\.)[ \t]*$")
_KEY_VAL_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:(?:[ \t]+(.*)|[ \t]*)$")
_BLOCK_SCALAR_RE = re.compile(r"^([>|])([1-9][+-]?|[+-][1-9]?)?(?:[ \t]+#.*)?$")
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


def _strip_inline_comment(val: str) -> str:
    """Strip an unquoted `# comment` preceded by whitespace (or leading `#`)."""
    s = val.strip()
    if not s:
        return ""
    if s.startswith("#"):
        return ""
    quote: str | None = None
    i = 0
    while i < len(s):
        ch = s[i]
        if quote == '"':
            if ch == "\\" and i + 1 < len(s):
                i += 2
                continue
            if ch == '"':
                quote = None
        elif quote == "'":
            if ch == "'":
                if i + 1 < len(s) and s[i + 1] == "'":
                    i += 2
                    continue
                quote = None
        else:
            if ch in ('"', "'"):
                quote = ch
            elif ch == "#" and i > 0 and s[i - 1] in (" ", "\t"):
                return s[:i].rstrip()
        i += 1
    return s


def _unquote_scalar(val: str) -> str:
    """Strip inline YAML comment (outside quotes) and unquote single/double-quoted scalars."""
    s = _strip_inline_comment(val)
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

    return s


def _find_closing_quote(text: str, quote: str) -> int:
    """Return index of matching unescaped closing quote starting after index 0, or -1."""
    i = 1
    while i < len(text):
        ch = text[i]
        if quote == '"':
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                return i
        else:
            if ch == "'":
                if i + 1 < len(text) and text[i + 1] == "'":
                    i += 2
                    continue
                return i
        i += 1
    return -1


def _is_sequence_line(stripped: str) -> bool:
    return stripped == "-" or stripped.startswith("- ")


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
        raw_val_part = (match.group(2) or "").strip()
        val_part = raw_val_part
        idx += 1

        # Case 1: Block scalar (`>`, `>-`, `>+`, `|`, `|-`, `|+`, optional indent digit & `# comment`)
        block_match = _BLOCK_SCALAR_RE.match(val_part)
        if block_match:
            is_folded = block_match.group(1) == ">"
            indicator = block_match.group(2) or ""
            explicit_indent: int | None = None
            for ch in indicator:
                if ch.isdigit():
                    explicit_indent = int(ch)
                    break
            block_lines: list[str] = []
            block_indent: int | None = explicit_indent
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

        # Strip inline comment for empty-value check (`key: # comment`)
        if _strip_inline_comment(val_part) == "":
            val_part = ""

        # Case 2: Empty value -> nested list (incl. indent-0 `- item`), nested dict, or plain multiline scalar
        if val_part == "":
            nested_list: list[str] = []
            nested_dict: dict[str, str] = {}
            plain_parts: list[str] = []
            mode: str | None = None  # "list" | "dict" | "plain"
            while idx < total:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("#"):
                    if mode == "plain" and not nxt_stripped:
                        plain_parts.append("")
                    idx += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent == 0:
                    if (mode is None or mode == "list") and _is_sequence_line(nxt_stripped):
                        mode = "list"
                        item_raw = "" if nxt_stripped == "-" else nxt_stripped[2:]
                        nested_list.append(_unquote_scalar(item_raw))
                        idx += 1
                        continue
                    break
                if mode is None:
                    if _is_sequence_line(nxt_stripped):
                        mode = "list"
                    elif _KEY_VAL_RE.match(nxt_stripped):
                        mode = "dict"
                    else:
                        mode = "plain"
                if mode == "list":
                    if _is_sequence_line(nxt_stripped):
                        item_raw = "" if nxt_stripped == "-" else nxt_stripped[2:]
                        nested_list.append(_unquote_scalar(item_raw))
                    idx += 1
                elif mode == "dict":
                    sub_match = _KEY_VAL_RE.match(nxt_stripped)
                    if sub_match:
                        nested_dict[sub_match.group(1)] = _unquote_scalar(sub_match.group(2) or "")
                    idx += 1
                else:
                    plain_parts.append(_strip_inline_comment(nxt_stripped))
                    idx += 1
            if mode == "list":
                result[key] = nested_list
            elif mode == "dict":
                result[key] = nested_dict
            elif mode == "plain":
                while plain_parts and plain_parts[-1] == "":
                    plain_parts.pop()
                # Fold plain multiline scalar: single newline -> space, blank line -> newline
                paragraphs = []
                buf = []
                for pl in plain_parts:
                    if pl == "":
                        if buf:
                            paragraphs.append(" ".join(buf))
                            buf = []
                    else:
                        buf.append(pl)
                if buf:
                    paragraphs.append(" ".join(buf))
                result[key] = "\n".join(paragraphs)
            else:
                result[key] = ""
            continue

        # Case 3: Inline list `[a, b]`
        uncommented_val = _strip_inline_comment(val_part)
        if uncommented_val.startswith("[") and uncommented_val.endswith("]"):
            result[key] = _parse_inline_list(uncommented_val)
            continue

        # Case 4: Quoted scalar (single-line or multiline)
        if val_part[0] in ('"', "'"):
            quote = val_part[0]
            close_idx = _find_closing_quote(val_part, quote)
            if close_idx != -1:
                result[key] = _unquote_scalar(val_part)
                continue
            # Accumulate multiline quoted scalar
            buf_lines = [val_part]
            while idx < total:
                nxt = lines[idx]
                buf_lines.append(nxt.strip())
                idx += 1
                joined = " ".join(part for part in buf_lines if part)
                if _find_closing_quote(joined, quote) != -1:
                    result[key] = _unquote_scalar(joined)
                    break
            else:
                result[key] = _unquote_scalar(" ".join(part for part in buf_lines if part))
            continue

        # Case 5: Plain inline scalar (possibly followed by indented continuation lines)
        value = _unquote_scalar(val_part)
        cont_parts = [value]
        while idx < total:
            nxt = lines[idx]
            nxt_stripped = nxt.strip()
            if not nxt_stripped:
                break
            nxt_indent = len(nxt) - len(nxt.lstrip(" "))
            if nxt_indent == 0:
                break
            if _is_sequence_line(nxt_stripped) or _KEY_VAL_RE.match(nxt_stripped):
                break
            cont_parts.append(_strip_inline_comment(nxt_stripped))
            idx += 1
        result[key] = " ".join(p for p in cont_parts if p)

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
        val_part = (match.group(2) or "").strip()
        idx += 1

        # Block scalar: skip its indented body lines (free-form text is valid inside block scalars)
        if _BLOCK_SCALAR_RE.match(val_part):
            while idx < total:
                nxt = lines[idx]
                if not nxt.strip():
                    idx += 1
                    continue
                nxt_leading = nxt[: len(nxt) - len(nxt.lstrip(" \t"))]
                if "\t" in nxt_leading:
                    errors.append((idx + 1, "Tab character used for YAML indentation inside block scalar."))
                    idx += 1
                    continue
                if len(nxt) - len(nxt.lstrip(" ")) == 0:
                    break
                idx += 1
            continue

        if not _strip_inline_comment(val_part):
            # Nested list (including indent-0 `- item`), nested mapping, or plain multiline scalar
            seen_mode: str | None = None
            while idx < total:
                nxt = lines[idx]
                nxt_stripped = nxt.strip()
                if not nxt_stripped or nxt_stripped.startswith("#"):
                    idx += 1
                    continue
                nxt_leading = nxt[: len(nxt) - len(nxt.lstrip(" \t"))]
                if "\t" in nxt_leading:
                    errors.append((idx + 1, "Tab character used for YAML indentation."))
                    idx += 1
                    continue
                if len(nxt) - len(nxt.lstrip(" ")) == 0:
                    if (seen_mode is None or seen_mode == "list") and _is_sequence_line(nxt_stripped):
                        seen_mode = "list"
                        idx += 1
                        continue
                    break
                if seen_mode is None:
                    if _is_sequence_line(nxt_stripped):
                        seen_mode = "list"
                    elif _KEY_VAL_RE.match(nxt_stripped):
                        seen_mode = "dict"
                    else:
                        seen_mode = "plain"
                idx += 1
            continue

        # Quoted scalar checks (support multiline quoted scalars!)
        if val_part[0] in ('"', "'"):
            quote = val_part[0]
            quote_label = "double" if quote == '"' else "single"
            close_idx = _find_closing_quote(val_part, quote)
            if close_idx != -1:
                rest = val_part[close_idx + 1 :].strip()
                if rest and not rest.startswith("#"):
                    errors.append(
                        (
                            line_no,
                            f"Unexpected trailing characters after closing {quote_label} quote in `{key}`: {rest[:40]}",
                        )
                    )
                continue

            # Scan continuation lines for the matching closing quote
            accum = val_part
            closed = False
            while idx < total:
                nxt = lines[idx]
                nxt_line_no = idx + 1
                nxt_leading = nxt[: len(nxt) - len(nxt.lstrip(" \t"))]
                if nxt.strip() and "\t" in nxt_leading:
                    errors.append((nxt_line_no, "Tab character used for YAML indentation."))
                if nxt.strip() and len(nxt) - len(nxt.lstrip(" ")) == 0:
                    # Wait: in YAML a closing quote can sit on an indent-0 or indented continuation;
                    # only stop early if it looks like a new top-level key without closing quote.
                    if _KEY_VAL_RE.match(nxt):
                        break
                accum = accum + "\n" + nxt
                idx += 1
                close_idx = _find_closing_quote(accum, quote)
                if close_idx != -1:
                    rest = accum[close_idx + 1 :].strip()
                    if rest and not rest.startswith("#"):
                        errors.append(
                            (
                                nxt_line_no,
                                f"Unexpected trailing characters after closing {quote_label} quote in `{key}`: {rest[:40]}",
                            )
                        )
                    closed = True
                    break
            if not closed:
                errors.append((line_no, f"Unclosed {quote_label}-quoted string in `{key}`."))
            continue

        # Strip inline `# comment` preceded by whitespace for unquoted checks
        unquoted = _strip_inline_comment(val_part)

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
                if marker[0] == "`" and "`" in line[m.end() :]:
                    out.append(line)
                    continue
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
    resolved_path: Path | None = None,
    scan_root: Path | None = None,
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
    res_path = resolved_path if resolved_path is not None else path.resolve()

    return SkillDoc(
        path=path,
        skill_dir=res_path.parent,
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
        resolved_path=res_path,
        scan_root=scan_root,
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
