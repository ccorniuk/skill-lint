"""Deterministic lint rules for AI skills and agent harness instructions."""

from __future__ import annotations

import difflib
import math
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Iterable

from skill_lint.config import LintConfig
from skill_lint.discovery import DiscoveryResult
from skill_lint.models import (
    SEVERITY_ORDER,
    AuditReport,
    DriftGroup,
    Finding,
    InstructionDoc,
    McpConfigDoc,
    MisnamedSkillDir,
    OverlapPair,
    RuleMeta,
    SkillDoc,
)
from skill_lint.parser import strip_fenced_code_blocks_preserve_lines

RULE_CATALOG: dict[str, RuleMeta] = {
    "SL001": RuleMeta("SL001", "error", "schema", "Missing or unclosed YAML frontmatter", "Make it a check"),
    "SL002": RuleMeta("SL002", "error", "schema", "Missing or invalid skill name", "Make it a check"),
    "SL003": RuleMeta("SL003", "warning", "schema", "Directory name mismatches frontmatter name", "One home"),
    "SL004": RuleMeta("SL004", "error", "schema", "Missing or empty skill description", "Make it a check"),
    "SL005": RuleMeta("SL005", "warning", "schema", "Description too short or exceeds length budget", "Load later"),
    "SL006": RuleMeta("SL006", "warning", "schema", "Empty or stub skill body", "Retire / Probation"),
    "SL007": RuleMeta("SL007", "error", "schema", "Misnamed or missing SKILL.md in skill folder", "One home"),
    "SL101": RuleMeta("SL101", "warning", "budget", "Oversized SKILL.md body (split references)", "Load later"),
    "SL102": RuleMeta("SL102", "warning", "budget", "Oversized always-loaded instruction file", "Load later"),
    "SL103": RuleMeta("SL103", "warning", "budget", "Total always-loaded harness budget exceeded", "Retire / Load later"),
    "SL201": RuleMeta("SL201", "error", "drift", "Duplicate skill across hosts with drifted content", "One home"),
    "SL202": RuleMeta("SL202", "warning", "drift", "Exact duplicate skill copied across multiple hosts", "One home"),
    "SL301": RuleMeta("SL301", "warning", "overlap", "Competing trigger descriptions between skills", "One home / Probation"),
    "SL302": RuleMeta("SL302", "info", "overlap", "Repeated instruction rule across multiple files", "One home"),
    "SL401": RuleMeta("SL401", "error", "portability", "Broken relative file reference inside SKILL.md", "Make it a check"),
    "SL402": RuleMeta("SL402", "warning", "portability", "Hardcoded local machine or user filesystem path", "One home"),
    "SL403": RuleMeta("SL403", "info", "portability", "Host-specific tool or hook referenced in skill", "Keep (host-specific)"),
    "SL404": RuleMeta("SL404", "error", "safety", "Potential hardcoded secret or API token literal", "Retire"),
    "SL501": RuleMeta("SL501", "error", "mcp", "Malformed MCP config or hardcoded credential in MCP env/headers", "Retire"),
    "SL502": RuleMeta("SL502", "warning", "mcp", "High MCP server count adding heavy always-loaded tool schema overhead", "Load later"),
}

_VALID_SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")

# Markdown links `[label](target)` — excludes images `![alt](src)` only? Images should also resolve if local!
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)\s]+)(?:\s+[\"'][^\"']*[\"'])?\)")
# Inline backticked relative asset paths inside SKILL.md
_BACKTICK_REL_PATH_RE = re.compile(
    r"`((?:\./)?(?:references|scripts|assets|templates|examples)/[A-Za-z0-9_./-]+)`"
)
# Cross-skill possessive prefix immediately before a backticked reference, e.g. `content-review's ` or `resource-capture skill's `
_SIBLING_OWNER_RE = re.compile(r"([a-z0-9][a-z0-9-]{1,63})(?:\s+skill)?['\u2019]s\s+$", re.IGNORECASE)
_DUP_FRONTMATTER_RE = re.compile(r"^\s*---[ \t]*\n(?:[^\n]*\n){1,30}?---[ \t]*(?:\n|$)")

# Hardcoded local filesystem path patterns
_WIN_USER_PATH_RE = re.compile(r"\b[A-Za-z]:\\Users\\([^\\\s\"'`<>|]+)", re.IGNORECASE)
_MAC_USER_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])/Users/([^/\s\"'`<>|]+)")
_LINUX_USER_PATH_RE = re.compile(r"(?<![A-Za-z0-9_:])/home/([^/\s\"'`<>|]+)")
_WIN_ALT_DRIVE_RE = re.compile(r"\b([D-Z]):\\([A-Za-z0-9_.-][^\\\s\"'`<>|]*)", re.IGNORECASE)

_PLACEHOLDER_USERS: set[str] = {
    "user",
    "username",
    "your-user",
    "your_user",
    "yourname",
    "your-name",
    "alice",
    "bob",
    "example",
    "me",
    "name",
    "you",
    "...",
    "<user>",
    "<username>",
}

# Host-locked primitives/tool names (word-boundary matches)
_HOST_SPECIFIC_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("claude-code", "SessionStart hook", re.compile(r"\bSessionStart\b")),
    ("claude-code", "PreToolUse/PostToolUse hook", re.compile(r"\b(?:PreToolUse|PostToolUse)\b")),
    ("claude-code", "TodoWrite/MultiEdit tool", re.compile(r"\b(?:TodoWrite|MultiEdit)\b")),
    ("claude-code", "Claude MCP tool prefix (mcp__*)", re.compile(r"\bmcp__[a-zA-Z0-9_]+")),
    ("antigravity", "Antigravity internal tool", re.compile(r"\b(?:invoke_subagent|update_focus|update_steps|call_mcp_tool|define_subagent|manage_subagents)\b")),
    ("antigravity", "Antigravity artifact metadata", re.compile(r"\bArtifactMetadata\b")),
]

# High-precision secret / token patterns
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("OpenAI / Anthropic API key", re.compile(r"\bsk-(?:proj-|ant-[A-Za-z0-9_-]*|live-|test-)?[A-Za-z0-9_-]{24,}\b")),
    ("GitHub personal access token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("Notion integration token", re.compile(r"\bntn_[A-Za-z0-9]{30,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{20,}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
]

_SECRET_PLACEHOLDER_HINTS = ("xxxx", "example", "placeholder", "your_", "redacted", "dummy", "test_key", "fake")
_SENSITIVE_MCP_KEY_RE = re.compile(r"(?:TOKEN|SECRET|API_?KEY|PASSWORD|PASSWD|AUTH|BEARER|CREDENTIAL)", re.IGNORECASE)

# Generic boilerplate stopwords excluded from competing-trigger similarity
_STOPWORDS: set[str] = {
    "a", "an", "and", "any", "are", "as", "ask", "asks", "at", "be", "before", "build", "by",
    "can", "check", "create", "do", "does", "dont", "don", "each", "for", "from", "get", "give",
    "have", "help", "how", "if", "in", "into", "is", "it", "its", "like", "make", "may", "more",
    "must", "need", "needs", "new", "not", "of", "on", "one", "only", "or", "other", "out", "over",
    "run", "set", "should", "skill", "skills", "so", "some", "such", "task", "tasks", "that",
    "the", "their", "them", "then", "this", "through", "to", "tool", "tools", "trigger", "use",
    "used", "user", "users", "using", "want", "wants", "when", "whenever", "where", "which",
    "who", "will", "with", "without", "work", "workflow", "working", "you", "your",
    "agent", "agents", "assistant", "claude", "codex", "chatgpt", "gemini", "antigravity",
    "file", "files", "folder", "project", "projects", "system", "guide", "based", "also",
    "about", "after", "all", "always", "automatically", "best", "clean", "clear", "complete",
    "content", "current", "data", "default", "different", "direct", "directly", "end", "every",
    "existing", "fast", "first", "full", "good", "high", "include", "includes", "including",
    "information", "input", "instructions", "keep", "list", "local", "manage", "mode", "multiple",
    "name", "output", "page", "pages", "part", "path", "plan", "process", "provide", "provides",
    "read", "ready", "real", "related", "report", "request", "requests", "results", "review",
    "rules", "same", "save", "search", "section", "send", "show", "simple", "single", "specific",
    "standard", "start", "step", "steps", "structured", "style", "support", "template", "text",
    "time", "turn", "type", "update", "via", "way", "well", "write", "writing",
}

_TOKEN_RE = re.compile(r"[a-z][a-z0-9-]{2,}")


def _emit(
    findings: list[Finding],
    config: LintConfig,
    finding: Finding,
) -> None:
    if not config.is_ignored_rule(finding.rule_id):
        findings.append(finding)


def _check_frontmatter_and_structure(
    skill: SkillDoc,
    config: LintConfig,
    findings: list[Finding],
) -> None:
    # SL007: case mismatch on SKILL.md filename itself (e.g. lowercase `skill.md` on Windows/macOS)
    if skill.actual_filename != "SKILL.md":
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL007",
                severity="error",
                message=f"Skill file is named '{skill.actual_filename}' instead of exact-case 'SKILL.md' (fails on case-sensitive Linux hosts).",
                path=skill.path,
                line=1,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion=f"Rename '{skill.actual_filename}' to 'SKILL.md'.",
                decision_hint="One home",
            ),
        )

    # SL001: frontmatter presence & closure
    if not skill.has_frontmatter:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message="Missing YAML frontmatter block (`--- ... ---`) at line 1.",
                path=skill.path,
                line=1,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add YAML frontmatter with required `name` and `description` fields at the top of SKILL.md.",
                decision_hint="Make it a check",
            ),
        )
        return

    if not skill.frontmatter_closed:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message="YAML frontmatter starts with `---` but is never closed with a matching `---`.",
                path=skill.path,
                line=1,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add a closing `---` line after your frontmatter fields.",
                decision_hint="Make it a check",
            ),
        )
        return

    # SL001: strict YAML syntax errors inside frontmatter (crashes Go yaml.v3 / PyYAML / js-yaml)
    for fm_offset, err_msg in skill.yaml_errors:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message=f"Strict YAML frontmatter error: {err_msg}",
                path=skill.path,
                line=1 + fm_offset,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Quote the YAML scalar value (e.g. `'...'`) or switch to a folded block scalar (`>-`).",
                decision_hint="Make it a check",
            ),
        )

    # SL001: duplicate frontmatter block immediately after the first block
    dup_fm = _DUP_FRONTMATTER_RE.match(skill.body)
    if dup_fm and re.search(r"^(?:name|description)\s*:", dup_fm.group(0), re.MULTILINE):
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL001",
                severity="error",
                message="Duplicate YAML frontmatter block detected at top of body. Hosts only parse the first block and ignore the second.",
                path=skill.path,
                line=skill.body_start_line,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Remove the stale duplicate frontmatter block so only one canonical YAML header exists.",
                decision_hint="Make it a check",
            ),
        )

    # SL002: name field validation
    if not skill.name:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL002",
                severity="error",
                message="Missing required `name` field in YAML frontmatter.",
                path=skill.path,
                line=2,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion=f"Add `name: {skill.skill_dir.name.lower()}` to frontmatter.",
                decision_hint="Make it a check",
            ),
        )
    elif len(skill.name) > 64 or not _VALID_SLUG_RE.match(skill.name):
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL002",
                severity="error",
                message=f"Invalid skill `name: {skill.name}` (must be 1-64 chars, lowercase letters/digits/hyphens only).",
                path=skill.path,
                line=2,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Use a lowercase kebab-case slug like `my-skill-name`.",
                decision_hint="Make it a check",
            ),
        )
    else:
        # SL003: folder name matches frontmatter name
        if skill.skill_dir.name != skill.name:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL003",
                    severity="warning",
                    message=f"Directory name '{skill.skill_dir.name}' does not match frontmatter `name: {skill.name}`.",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion=f"Rename directory to '{skill.name}' or update frontmatter `name` to match.",
                    decision_hint="One home",
                ),
            )

    # SL004 / SL005: description presence and quality
    if not skill.description:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL004",
                severity="error",
                message="Missing or empty `description` field in YAML frontmatter.",
                path=skill.path,
                line=2,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add a concise `description` explaining what the skill does and when to trigger it.",
                decision_hint="Make it a check",
            ),
        )
    else:
        desc_len = len(skill.description)
        if desc_len < config.min_description_chars:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL005",
                    severity="warning",
                    message=f"Description is too short ({desc_len} chars; min {config.min_description_chars}). Agents may fail to trigger this skill reliably.",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="State both the specific job and explicit trigger phrases ('Use when...').",
                    decision_hint="Make it a check",
                ),
            )
        elif desc_len > config.max_description_chars:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL005",
                    severity="warning",
                    message=f"Description exceeds spec limit ({desc_len} chars; max {config.max_description_chars}). Descriptions are loaded on every turn.",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="Trim description to <= 500 chars and move detail into the SKILL.md body.",
                    decision_hint="Load later",
                ),
            )
        elif desc_len > config.advisory_description_chars:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL005",
                    severity="info",
                    message=f"Long description ({desc_len} chars, ~{skill.frontmatter_est_tokens} tokens loaded on every turn).",
                    path=skill.path,
                    line=2,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion=f"Consider tightening description under {config.advisory_description_chars} chars to reduce always-loaded metadata overhead.",
                    decision_hint="Load later",
                ),
            )

    # SL006: empty or stub body
    if skill.word_count < config.min_body_words:
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL006",
                severity="warning",
                message=f"Skill body is very short ({skill.word_count} words; min {config.min_body_words}).",
                path=skill.path,
                line=skill.body_start_line,
                skill_name=skill.display_name,
                host=skill.host,
                suggestion="Add concrete steps and proof-of-done criteria, or retire if obsolete.",
                decision_hint="Retire / Probation",
            ),
        )


def _check_budgets(
    skills: list[SkillDoc],
    instructions: list[InstructionDoc],
    config: LintConfig,
    findings: list[Finding],
) -> tuple[int, int, int]:
    # SL101: individual SKILL.md body size
    for skill in skills:
        if skill.line_count > config.max_skill_lines or skill.est_tokens > config.max_skill_tokens:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL101",
                    severity="warning",
                    message=(
                        f"Oversized SKILL.md ({skill.line_count} lines, ~{skill.est_tokens:,} est. tokens; "
                        f"thresholds: {config.max_skill_lines} lines / {config.max_skill_tokens:,} tokens)."
                    ),
                    path=skill.path,
                    line=skill.body_start_line,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="Move static reference tables, schemas, and long examples into `references/` and link them on demand.",
                    decision_hint="Load later",
                ),
            )

    # SL102: always-loaded instruction file size
    for inst in instructions:
        if inst.est_tokens > config.error_instruction_tokens:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL102",
                    severity="error",
                    message=(
                        f"Always-loaded {inst.path.name} is heavily bloated "
                        f"({inst.line_count} lines, ~{inst.est_tokens:,} est. tokens; error threshold {config.error_instruction_tokens:,})."
                    ),
                    path=inst.path,
                    line=1,
                    host=inst.host,
                    suggestion="Keep always-loaded files lean; move task-specific workflows into on-demand SKILL.md files.",
                    decision_hint="Load later",
                ),
            )
        elif inst.est_tokens > config.warn_instruction_tokens:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL102",
                    severity="warning",
                    message=(
                        f"Always-loaded {inst.path.name} is large "
                        f"({inst.line_count} lines, ~{inst.est_tokens:,} est. tokens; warn threshold {config.warn_instruction_tokens:,})."
                    ),
                    path=inst.path,
                    line=1,
                    host=inst.host,
                    suggestion="Move niche rules out of always-loaded context into skills or on-demand reference docs.",
                    decision_hint="Load later",
                ),
            )

    # SL103: always-loaded harness budget evaluated per effective host (so multi-host setups
    # are judged on what each agent actually injects per turn, not summed across unrelated hosts).
    skill_meta_tokens = sum(s.frontmatter_est_tokens for s in skills)
    inst_tokens = sum(i.est_tokens for i in instructions)
    total_always_loaded = skill_meta_tokens + inst_tokens

    def _effective_host(host_label: str) -> str:
        if host_label == "claude-synced":
            return "claude"
        return host_label

    shared_agents_skills = [s for s in skills if s.host == "agents"]
    shared_agents_tokens = sum(s.frontmatter_est_tokens for s in shared_agents_skills)

    primary_hosts = sorted(
        {
            _effective_host(h)
            for h in ([s.host for s in skills] + [i.host for i in instructions])
            if h != "agents"
        }
    )

    if not primary_hosts and shared_agents_skills:
        primary_hosts = ["agents"]

    if primary_hosts:
        for phost in primary_hosts:
            h_skills = [s for s in skills if _effective_host(s.host) == phost]
            h_insts = [i for i in instructions if _effective_host(i.host) == phost]
            h_skill_tok = sum(s.frontmatter_est_tokens for s in h_skills)
            h_inst_tok = sum(i.est_tokens for i in h_insts)
            # Shared `.agents/skills` are also loaded by concrete hosts (antigravity/claude/codex)
            include_shared = phost in ("antigravity", "claude", "codex")
            effective_skill_count = len(h_skills) + (len(shared_agents_skills) if include_shared else 0)
            effective_skill_tok = h_skill_tok + (shared_agents_tokens if include_shared else 0)
            effective_total = effective_skill_tok + h_inst_tok

            if effective_total > config.warn_always_loaded_tokens:
                _emit(
                    findings,
                    config,
                    Finding(
                        rule_id="SL103",
                        severity="warning",
                        message=(
                            f"Host '{phost}' always-loaded overhead is ~{effective_total:,} est. tokens per turn "
                            f"({effective_skill_count} skill descriptions = ~{effective_skill_tok:,} tok + "
                            f"{len(h_insts)} instruction file(s) = ~{h_inst_tok:,} tok; budget {config.warn_always_loaded_tokens:,})."
                        ),
                        host=phost,
                        suggestion="Retire unused skills, consolidate duplicates, and tighten verbose descriptions on this host.",
                        decision_hint="Retire / Load later",
                    ),
                )

    return total_always_loaded, skill_meta_tokens, inst_tokens


def _check_misnamed_dirs(
    misnamed_dirs: list[MisnamedSkillDir],
    config: LintConfig,
    findings: list[Finding],
) -> None:
    for item in misnamed_dirs:
        cand_str = ", ".join(item.candidates) if item.candidates else "(none)"
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL007",
                severity="error",
                message=f"Skill directory '{item.skill_dir.name}' has no `SKILL.md` (found: {cand_str}). Hosts will silently skip this skill.",
                path=item.skill_dir,
                skill_name=item.skill_dir.name,
                host=item.host,
                suggestion=f"Rename the primary skill file in '{item.skill_dir.name}' to exact-case `SKILL.md`, or remove the orphaned folder.",
                decision_hint="One home",
            ),
        )


def _check_drift_and_duplicates(
    skills: list[SkillDoc],
    config: LintConfig,
    findings: list[Finding],
) -> list[DriftGroup]:
    by_name: dict[str, list[SkillDoc]] = defaultdict(list)
    for skill in skills:
        key = skill.display_name.lower()
        by_name[key].append(skill)

    groups: list[DriftGroup] = []
    for key in sorted(by_name):
        entries = by_name[key]
        if len(entries) < 2:
            continue

        unique_hashes = {e.content_hash for e in entries}
        drifted = len(unique_hashes) > 1

        diff_preview = ""
        if drifted:
            first, second = entries[0], entries[1]
            diff_lines = list(
                difflib.unified_diff(
                    first.raw_text.split("\n"),
                    second.raw_text.split("\n"),
                    fromfile=f"{first.host}:{first.path}",
                    tofile=f"{second.host}:{second.path}",
                    lineterm="",
                    n=2,
                )
            )
            added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
            removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
            if config.diff_drift:
                max_preview = 45
                preview_slice = diff_lines[:max_preview]
                if len(diff_lines) > max_preview:
                    preview_slice.append(f"... ({len(diff_lines) - max_preview} more diff lines)")
                diff_preview = "\n".join(preview_slice)

            locs = ", ".join(f"{e.host} ({e.path})" for e in entries)
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL201",
                    severity="error",
                    message=(
                        f"Skill '{entries[0].display_name}' exists in {len(entries)} places and HAS DRIFTED "
                        f"(+{added}/-{removed} lines between first two copies): {locs}"
                    ),
                    path=entries[0].path,
                    skill_name=entries[0].display_name,
                    host=",".join(sorted({e.host for e in entries})),
                    suggestion="Pick one canonical home (e.g. `.agents/skills/<name>`), reconcile differences, and remove or symlink stale copies.",
                    decision_hint="One home",
                    details={"added_lines": added, "removed_lines": removed, "locations": [str(e.path) for e in entries]},
                ),
            )
        else:
            locs = ", ".join(f"{e.host} ({e.path})" for e in entries)
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL202",
                    severity="warning",
                    message=f"Skill '{entries[0].display_name}' is duplicated identically in {len(entries)} locations: {locs}",
                    path=entries[0].path,
                    skill_name=entries[0].display_name,
                    host=",".join(sorted({e.host for e in entries})),
                    suggestion="Consolidate to one authoritative copy (or symlink) so edits do not drift across hosts.",
                    decision_hint="One home",
                    details={"locations": [str(e.path) for e in entries]},
                ),
            )

        groups.append(
            DriftGroup(
                skill_name=entries[0].display_name,
                entries=entries,
                drifted=drifted,
                diff_preview=diff_preview,
            )
        )

    return groups


def _extract_meaningful_terms(text: str) -> list[str]:
    """Extract normalized domain keywords + bigrams from a skill description."""
    raw_tokens = [t for t in _TOKEN_RE.findall(text.lower()) if t not in _STOPWORDS]
    # Simple plural normalization for stronger matching (e.g. videos -> video, posts -> post)
    norm_tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) > 4 and tok.endswith("ies"):
            norm_tokens.append(tok[:-3] + "y")
        elif len(tok) > 4 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
            norm_tokens.append(tok[:-1])
        else:
            norm_tokens.append(tok)

    bigrams = [f"{norm_tokens[i]} {norm_tokens[i + 1]}" for i in range(len(norm_tokens) - 1)]
    return norm_tokens + bigrams


def _check_competing_triggers(
    skills: list[SkillDoc],
    config: LintConfig,
    findings: list[Finding],
) -> list[OverlapPair]:
    eligible = [s for s in skills if len(s.description) >= config.min_description_chars]
    if len(eligible) < 2:
        return []

    term_lists: list[list[str]] = [_extract_meaningful_terms(s.description) for s in eligible]
    doc_freq: Counter[str] = Counter()
    for terms in term_lists:
        for unique_t in set(terms):
            doc_freq[unique_t] += 1

    n_docs = len(eligible)
    vectors: list[dict[str, float]] = []
    norms: list[float] = []
    for terms in term_lists:
        tf = Counter(terms)
        vec: dict[str, float] = {}
        for t, count in tf.items():
            # Smooth IDF so common domain terms are down-weighted while distinct triggers stand out
            idf = math.log((n_docs + 1.0) / (doc_freq[t] + 1.0)) + 1.0
            weight = (1.0 + math.log(count)) * idf
            # Slight boost for bigrams
            if " " in t:
                weight *= 1.15
            vec[t] = weight
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        vectors.append(vec)
        norms.append(norm)

    best_by_name_pair: dict[tuple[str, str], OverlapPair] = {}

    for i in range(len(eligible)):
        sa = eligible[i]
        va = vectors[i]
        na = norms[i]
        if not va:
            continue
        for j in range(i + 1, len(eligible)):
            sb = eligible[j]
            # Skip identical skill names (already handled by drift/duplicate rules SL201/SL202)
            if sa.display_name.lower() == sb.display_name.lower():
                continue
            vb = vectors[j]
            if not vb:
                continue

            shared_keys = set(va).intersection(vb)
            if not shared_keys:
                continue

            shared_unigrams = sorted(k for k in shared_keys if " " not in k)
            if len(shared_unigrams) < 3:
                continue

            dot = sum(va[k] * vb[k] for k in shared_keys)
            score = dot / (na * norms[j])
            if score < config.overlap_threshold:
                continue

            pair_key = tuple(sorted((sa.display_name.lower(), sb.display_name.lower())))
            # Rank shared terms by combined TF-IDF weight for readable diagnostics
            top_terms = sorted(
                shared_unigrams,
                key=lambda k: -(va[k] + vb[k]),
            )[:8]

            candidate = OverlapPair(
                skill_a=sa.display_name,
                host_a=sa.host,
                path_a=sa.path,
                skill_b=sb.display_name,
                host_b=sb.host,
                path_b=sb.path,
                score=score,
                shared_terms=top_terms,
            )
            prev = best_by_name_pair.get(pair_key)
            if prev is None or candidate.score > prev.score:
                best_by_name_pair[pair_key] = candidate

    overlaps = sorted(best_by_name_pair.values(), key=lambda o: (-o.score, o.skill_a, o.skill_b))

    for ov in overlaps:
        terms_str = ", ".join(ov.shared_terms)
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL301",
                severity="warning",
                message=(
                    f"Competing triggers ({ov.score:.0%} similarity): "
                    f"'{ov.skill_a}' [{ov.host_a}] vs '{ov.skill_b}' [{ov.host_b}] "
                    f"(shared terms: {terms_str})."
                ),
                path=ov.path_a,
                skill_name=ov.skill_a,
                host=ov.host_a,
                suggestion="Clarify non-overlapping 'Use when / Don't use for' boundaries, or merge into one skill.",
                decision_hint="One home / Probation",
                details={
                    "other_skill": ov.skill_b,
                    "other_host": ov.host_b,
                    "other_path": str(ov.path_b),
                    "score": round(ov.score, 3),
                    "shared_terms": ov.shared_terms,
                },
            ),
        )

    return overlaps


def _check_repeated_rules(
    skills: list[SkillDoc],
    instructions: list[InstructionDoc],
    config: LintConfig,
    findings: list[Finding],
) -> None:
    """Detect verbatim repeated instruction bullets/paragraphs across distinct files."""
    # Map normalized rule text -> list of (path, label, original_line_snippet)
    occurrences: dict[str, list[tuple[Path, str, str]]] = defaultdict(list)

    def _collect(text: str, path: Path, label: str) -> None:
        cleaned = strip_fenced_code_blocks_preserve_lines(text)
        seen_in_file: set[str] = set()
        for raw_line in cleaned.split("\n"):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("|") or line.startswith(">"):
                continue
            # Strip leading markdown list bullets/numbers
            line_body = re.sub(r"^(?:[-*+]|\d+\.)\s+", "", line)
            norm = re.sub(r"[^a-z0-9\s]", "", line_body.lower())
            norm = re.sub(r"\s+", " ", norm).strip()
            words = norm.split()
            if len(words) < config.min_duplicate_rule_words:
                continue
            if norm in seen_in_file:
                continue
            seen_in_file.add(norm)
            occurrences[norm].append((path, label, line_body[:110]))

    # Avoid double-counting exact duplicate skills (SL202 already flags them)
    seen_skill_hashes: set[tuple[str, str]] = set()
    for skill in skills:
        sig = (skill.display_name.lower(), skill.content_hash)
        if sig in seen_skill_hashes:
            continue
        seen_skill_hashes.add(sig)
        _collect(skill.body, skill.path, f"skill:{skill.display_name}")

    for inst in instructions:
        _collect(inst.raw_text, inst.path, f"inst:{inst.path.name}")

    emitted = 0
    for norm_text, locs in sorted(occurrences.items(), key=lambda kv: (-len(kv[1]), kv[0])):
        # Only flag if repeated across at least 2 distinct skill/instruction names
        distinct_labels = {lbl for _, lbl, _ in locs}
        if len(distinct_labels) < 2:
            continue
        files_str = ", ".join(sorted(distinct_labels)[:4])
        if len(distinct_labels) > 4:
            files_str += f" (+{len(distinct_labels) - 4} more)"
        snippet = locs[0][2]
        if len(snippet) == 110:
            snippet += "..."
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL302",
                severity="info",
                message=f"Rule repeated verbatim across {len(distinct_labels)} files ({files_str}): \"{snippet}\"",
                path=locs[0][0],
                suggestion="Keep one authoritative home for shared rules and reference it instead of copy-pasting.",
                decision_hint="One home",
            ),
        )
        emitted += 1
        if emitted >= 15:
            break


def _is_external_or_template_target(target: str) -> bool:
    t = target.strip()
    if not t:
        return True
    low = t.lower()
    if low.startswith(("http://", "https://", "mailto:", "file://", "tel:", "data:", "#")):
        return True
    if any(ch in t for ch in ("<", ">", "{", "}", "*", "$", "%")):
        return True
    # Windows drive path or absolute unix path (handled by SL402, not relative ref SL401)
    if re.match(r"^[A-Za-z]:[/\\]", t) or t.startswith("/"):
        return True
    return False


def _check_portability_and_safety(
    skills: list[SkillDoc],
    instructions: list[InstructionDoc],
    config: LintConfig,
    findings: list[Finding],
) -> None:
    # SL401: Broken relative references inside SKILL.md (outside fenced code blocks)
    for skill in skills:
        cleaned_body = strip_fenced_code_blocks_preserve_lines(skill.body)
        lines = cleaned_body.split("\n")
        reported_targets: set[str] = set()

        for offset, line in enumerate(lines):
            line_no = skill.body_start_line + offset
            candidates: list[tuple[str, int]] = []
            for m in _MD_LINK_RE.finditer(line):
                candidates.append((m.group(1), m.start()))
            for m in _BACKTICK_REL_PATH_RE.finditer(line):
                candidates.append((m.group(1), m.start()))

            for raw_target, match_start in candidates:
                if _is_external_or_template_target(raw_target):
                    continue
                # Strip anchor `#...` or query `?...`
                clean_rel = raw_target.split("#", 1)[0].split("?", 1)[0].strip()
                if not clean_rel or clean_rel in reported_targets:
                    continue
                resolved = skill.skill_dir / clean_rel
                if resolved.exists():
                    continue
                # Check sibling-skill possessive reference (e.g. "content-review's `references/ai-patterns.md`")
                prefix_text = line[:match_start]
                owner_match = _SIBLING_OWNER_RE.search(prefix_text)
                if owner_match:
                    sibling_name = owner_match.group(1)
                    sibling_target = skill.skill_dir.parent / sibling_name / clean_rel
                    if sibling_target.exists():
                        continue
                reported_targets.add(clean_rel)
                _emit(
                    findings,
                    config,
                    Finding(
                        rule_id="SL401",
                        severity="error",
                        message=f"Broken relative reference `{clean_rel}` does not exist under '{skill.skill_dir.name}/'.",
                        path=skill.path,
                        line=line_no,
                        skill_name=skill.display_name,
                        host=skill.host,
                        suggestion="Create the referenced file, fix the relative path, or remove the dead reference.",
                        decision_hint="Make it a check",
                    ),
                )

    # SL402: Hardcoded machine/user paths (skills + workspace instructions)
    for skill in skills:
        _scan_hardcoded_paths(skill.raw_text, skill.path, skill.display_name, skill.host, config, findings)
    for inst in instructions:
        if inst.scope == "workspace":
            _scan_hardcoded_paths(inst.raw_text, inst.path, None, inst.host, config, findings)

    # SL403: Host-specific tools or hooks inside SKILL.md
    for skill in skills:
        cleaned_body = strip_fenced_code_blocks_preserve_lines(skill.body)
        hits: list[str] = []
        first_line: int | None = None
        for offset, line in enumerate(cleaned_body.split("\n")):
            for vendor, label, pat in _HOST_SPECIFIC_PATTERNS:
                if pat.search(line):
                    tag = f"{label} ({vendor})"
                    if tag not in hits:
                        hits.append(tag)
                        if first_line is None:
                            first_line = skill.body_start_line + offset
        if hits:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL403",
                    severity="info",
                    message=f"References host-specific primitive(s): {', '.join(hits[:4])}. May not execute cleanly on other hosts.",
                    path=skill.path,
                    line=first_line,
                    skill_name=skill.display_name,
                    host=skill.host,
                    suggestion="Use tool-agnostic wording or document host compatibility explicitly if sharing cross-host.",
                    decision_hint="Keep (host-specific)",
                ),
            )

    # SL404: Potential hardcoded secrets (scan all skills and instructions, including code blocks)
    all_targets: list[tuple[str, Path, str | None, str]] = [
        (s.raw_text, s.path, s.display_name, s.host) for s in skills
    ] + [
        (i.raw_text, i.path, None, i.host) for i in instructions
    ]
    for raw_text, fpath, sname, host in all_targets:
        for line_no, line in enumerate(raw_text.split("\n"), start=1):
            low_line = line.lower()
            for label, pat in _SECRET_PATTERNS:
                match = pat.search(line)
                if not match:
                    continue
                token_val = match.group(0)
                if any(h in token_val.lower() or h in low_line for h in _SECRET_PLACEHOLDER_HINTS):
                    continue
                masked = token_val[:8] + "..." + token_val[-4:] if len(token_val) > 16 else "***"
                _emit(
                    findings,
                    config,
                    Finding(
                        rule_id="SL404",
                        severity="error",
                        message=f"Possible hardcoded {label} detected (`{masked}`).",
                        path=fpath,
                        line=line_no,
                        skill_name=sname,
                        host=host,
                        suggestion="Remove the credential immediately, rotate it if exposed, and read secrets from environment variables.",
                        decision_hint="Retire",
                    ),
                )


def _scan_hardcoded_paths(
    raw_text: str,
    path: Path,
    skill_name: str | None,
    host: str,
    config: LintConfig,
    findings: list[Finding],
) -> None:
    found_examples: list[str] = []
    first_line: int | None = None

    for line_no, line in enumerate(raw_text.split("\n"), start=1):
        for pat in (_WIN_USER_PATH_RE, _MAC_USER_PATH_RE, _LINUX_USER_PATH_RE):
            for m in pat.finditer(line):
                user_seg = m.group(1).strip().lower()
                if (
                    user_seg in _PLACEHOLDER_USERS
                    or user_seg.startswith(("<", "{", "$", "%", "."))
                    or "..." in user_seg
                ):
                    continue
                snippet = m.group(0)
                if snippet not in found_examples:
                    found_examples.append(snippet)
                    if first_line is None:
                        first_line = line_no
        for m in _WIN_ALT_DRIVE_RE.finditer(line):
            snippet = m.group(0)
            if any(ph in snippet.lower() for ph in ("<", "{", "example", "your-")):
                continue
            if snippet not in found_examples:
                found_examples.append(snippet)
                if first_line is None:
                    first_line = line_no

    if found_examples:
        preview = ", ".join(f"`{p}`" for p in found_examples[:3])
        extra = f" (+{len(found_examples) - 3} more)" if len(found_examples) > 3 else ""
        _emit(
            findings,
            config,
            Finding(
                rule_id="SL402",
                severity="warning",
                message=f"Hardcoded local filesystem path(s) found: {preview}{extra}.",
                path=path,
                line=first_line,
                skill_name=skill_name,
                host=host,
                suggestion="Replace personal/drive paths with `~`, environment variables, relative paths, or a config file if sharing publicly.",
                decision_hint="One home",
            ),
        )


def _check_mcp_configs(
    mcp_configs: list[McpConfigDoc],
    config: LintConfig,
    findings: list[Finding],
) -> int:
    """Audit discovered MCP configs for parse errors, hardcoded env secrets (SL501), and server bloat (SL502)."""
    servers_by_host: dict[str, set[str]] = defaultdict(set)

    for doc in mcp_configs:
        if doc.parse_error:
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL501",
                    severity="error",
                    message=f"Failed to parse MCP config '{doc.path.name}': {doc.parse_error}",
                    path=doc.path,
                    line=1,
                    host=doc.host,
                    suggestion="Fix the JSON syntax so your host can load MCP servers cleanly.",
                    decision_hint="Make it a check",
                ),
            )
            continue

        for srv_name, srv_cfg in doc.servers.items():
            servers_by_host[doc.host].add(srv_name)
            if not isinstance(srv_cfg, dict):
                continue

            # Check env and headers dicts for hardcoded credentials
            for section_key in ("env", "headers"):
                mapping = srv_cfg.get(section_key)
                if not isinstance(mapping, dict):
                    continue
                for k, v in mapping.items():
                    if not isinstance(v, str):
                        continue
                    val = v.strip()
                    if not val:
                        continue
                    # Ignore env-var interpolation placeholders (`${VAR}`, `$VAR`, `<...>`, `YOUR_...`)
                    if val.startswith(("$", "${", "<", "{", "%")) or any(
                        h in val.lower() for h in _SECRET_PLACEHOLDER_HINTS
                    ):
                        continue
                    is_known_token = any(pat.search(val) for _, pat in _SECRET_PATTERNS)
                    is_sensitive_literal = bool(_SENSITIVE_MCP_KEY_RE.search(str(k)) and len(val) >= 12)
                    if is_known_token or is_sensitive_literal:
                        _emit(
                            findings,
                            config,
                            Finding(
                                rule_id="SL501",
                                severity="error",
                                message=f"Hardcoded credential in MCP server '{srv_name}' ({section_key}.{k}).",
                                path=doc.path,
                                host=doc.host,
                                suggestion="Replace literal secret with an environment variable reference (e.g. `${" + str(k).upper() + "}`) or OS keychain.",
                                decision_hint="Retire",
                            ),
                        )

    # SL502: Too many always-loaded MCP servers on one host
    for host, names in sorted(servers_by_host.items()):
        if len(names) > config.max_mcp_servers_per_host:
            est_tok = len(names) * config.est_tokens_per_mcp_server
            _emit(
                findings,
                config,
                Finding(
                    rule_id="SL502",
                    severity="warning",
                    message=(
                        f"Host '{host}' has {len(names)} configured MCP servers (~{est_tok:,} est. tool-schema tokens; "
                        f"threshold {config.max_mcp_servers_per_host})."
                    ),
                    host=host,
                    suggestion="Disable unused MCP servers or move project-specific servers to local `.mcp.json` configs.",
                    decision_hint="Load later",
                ),
            )

    return sum(len(s) for s in servers_by_host.values())


def compute_health_score(findings: list[Finding]) -> int:
    """Compute a 0-100 deterministic harness health score."""
    err_c = sum(1 for f in findings if f.severity == "error")
    warn_c = sum(1 for f in findings if f.severity == "warning")
    info_c = sum(1 for f in findings if f.severity == "info")
    return max(0, min(100, 100 - (err_c * 15) - (warn_c * 4) - info_c))


def run_lint(discovery: DiscoveryResult, config: LintConfig) -> AuditReport:
    """Execute all lint rules against discovered skills, instructions, and MCP configs."""
    findings: list[Finding] = []

    _check_misnamed_dirs(discovery.misnamed_dirs, config, findings)
    for skill in discovery.skills:
        _check_frontmatter_and_structure(skill, config, findings)

    total_always, skill_meta_tok, inst_tok = _check_budgets(
        discovery.skills,
        discovery.instructions,
        config,
        findings,
    )
    drift_groups = _check_drift_and_duplicates(discovery.skills, config, findings)
    overlaps = _check_competing_triggers(discovery.skills, config, findings)
    _check_repeated_rules(discovery.skills, discovery.instructions, config, findings)
    _check_portability_and_safety(discovery.skills, discovery.instructions, config, findings)
    mcp_server_count = _check_mcp_configs(discovery.mcp_configs, config, findings)

    findings.sort(
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity, 9),
            f.rule_id,
            str(f.path or "").lower(),
            f.line or 0,
        )
    )

    health_score = compute_health_score(findings)

    return AuditReport(
        scanned_roots=discovery.scanned_roots,
        skills=discovery.skills,
        instructions=discovery.instructions,
        misnamed_dirs=discovery.misnamed_dirs,
        findings=findings,
        overlaps=overlaps,
        drift_groups=drift_groups,
        always_loaded_tokens=total_always,
        skill_metadata_tokens=skill_meta_tok,
        instruction_tokens=inst_tok,
        mcp_configs=discovery.mcp_configs,
        mcp_server_count=mcp_server_count,
        health_score=health_score,
    )


def format_rule_catalog() -> Iterable[RuleMeta]:
    """Return sorted rule metadata entries."""
    return [RULE_CATALOG[k] for k in sorted(RULE_CATALOG)]
