"""Multi-host discovery for AI skills and always-loaded instruction files."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from skill_lint.config import LintConfig
from skill_lint.models import InstructionDoc, McpConfigDoc, MisnamedSkillDir, SkillDoc
from skill_lint.parser import parse_instruction_file, parse_skill_file

SKIP_DIR_NAMES: set[str] = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "dist",
    "build",
    ".next",
    ".turbo",
    "target",
}

# Container directories inside a skills root that are NOT individual skill folders themselves
NON_SKILL_CONTAINERS: set[str] = {
    "synced",
    ".system",
    "_archive",
    "archive",
    "assets",
    "scripts",
    "references",
    "templates",
    "shared",
    "common",
    "lib",
}

WORKSPACE_INSTRUCTION_FILES: tuple[tuple[str, str], ...] = (
    ("CLAUDE.md", "claude"),
    ("AGENTS.md", "codex"),
    ("GEMINI.md", "antigravity"),
    (".cursorrules", "cursor"),
)

WORKSPACE_SKILL_SUBDIRS: tuple[tuple[str, str], ...] = (
    ("skills", "workspace"),
    (".agents/skills", "agents"),
    (".claude/skills", "claude"),
    (".codex/skills", "codex"),
    (".gemini/skills", "antigravity"),
)


@dataclass
class DiscoveryResult:
    """All files discovered during a scan."""

    scanned_roots: list[str] = field(default_factory=list)
    skills: list[SkillDoc] = field(default_factory=list)
    instructions: list[InstructionDoc] = field(default_factory=list)
    misnamed_dirs: list[MisnamedSkillDir] = field(default_factory=list)
    mcp_configs: list[McpConfigDoc] = field(default_factory=list)


def get_home_skill_roots(home: Path | None = None) -> list[tuple[Path, str]]:
    """Return standard user-level AI skill directories across major hosts."""
    base = home or Path.home()
    return [
        (base / ".gemini" / "config" / "skills", "antigravity"),
        (base / ".gemini" / "antigravity" / "skills", "antigravity"),
        (base / ".claude" / "skills", "claude"),
        (base / ".codex" / "skills", "codex"),
        (base / ".agents" / "skills", "agents"),
        (base / ".config" / "agents" / "skills", "agents"),
    ]


def get_home_instruction_files(home: Path | None = None) -> list[tuple[Path, str]]:
    """Return standard user-level always-loaded global instruction files."""
    base = home or Path.home()
    return [
        (base / ".claude" / "CLAUDE.md", "claude"),
        (base / ".codex" / "AGENTS.md", "codex"),
        (base / ".gemini" / "config" / "GEMINI.md", "antigravity"),
        (base / ".gemini" / "GEMINI.md", "antigravity"),
    ]


def get_home_mcp_configs(home: Path | None = None) -> list[tuple[Path, str]]:
    """Return standard user-level MCP server configuration files."""
    base = home or Path.home()
    return [
        (base / ".claude" / ".mcp.json", "claude"),
        (base / ".claude.json", "claude"),
        (base / ".codex" / "mcp.json", "codex"),
        (base / ".gemini" / "antigravity" / "mcp_config.json", "antigravity"),
        (base / ".gemini" / "settings.json", "antigravity"),
        (base / ".cursor" / "mcp.json", "cursor"),
    ]


def parse_mcp_config_file(path: Path, host: str, scope: str) -> McpConfigDoc | None:
    """Parse an MCP JSON config file; returns None if a shared settings file has no MCP block."""
    try:
        raw_text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return None

    typed_scope = "global" if scope == "global" else "workspace"
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        # Only report parse errors on dedicated MCP files (not generic settings files)
        if "mcp" in path.name.lower():
            return McpConfigDoc(
                path=path,
                host=host,
                scope=typed_scope,
                raw_text=raw_text,
                servers={},
                parse_error=f"Invalid JSON: {exc}",
            )
        return None

    if not isinstance(data, dict):
        return None

    servers = data.get("mcpServers")
    if not isinstance(servers, dict):
        servers = data.get("servers") if "mcp" in path.name.lower() else None
    if not isinstance(servers, dict):
        if "mcp" in path.name.lower():
            return McpConfigDoc(path=path, host=host, scope=typed_scope, raw_text=raw_text, servers={})
        return None

    return McpConfigDoc(path=path, host=host, scope=typed_scope, raw_text=raw_text, servers=servers)


def _actual_entry_name(file_path: Path) -> str:
    """Return the exact on-disk filename (case-sensitive even on Windows/macOS)."""
    try:
        target_lower = file_path.name.lower()
        with os.scandir(file_path.parent) as entries:
            for entry in entries:
                if entry.name.lower() == target_lower:
                    return entry.name
    except OSError:
        pass
    return file_path.name


def _infer_host(path: Path, default_host: str) -> tuple[str, bool]:
    """Infer host label and whether the skill lives in a vendor `.system` directory."""
    parts_lower = [p.lower() for p in path.parts]
    is_system = ".system" in parts_lower

    if ".claude" in parts_lower:
        if "synced" in parts_lower:
            return "claude-synced", is_system
        return "claude", is_system
    if ".codex" in parts_lower:
        return "codex", is_system
    if ".gemini" in parts_lower:
        return "antigravity", is_system
    if ".agents" in parts_lower:
        return "agents", is_system
    if ".cursor" in parts_lower:
        return "cursor", is_system
    return default_host, is_system


def _is_skill_markdown(filename: str) -> bool:
    return filename.lower() == "skill.md"


def _is_mcp_config_filename(filename: str) -> bool:
    low = filename.lower()
    return low in (".mcp.json", "mcp.json", "mcp_config.json", ".claude.json") or (
        "mcp" in low and low.endswith(".json")
    )


def _is_misnamed_skill_candidate(filename: str) -> bool:
    low = filename.lower()
    if low == "skill.md":
        return False
    return low.endswith(".md") and ("skill" in low or low == "readme.md" or low == "instructions.md")


def _scan_skills_tree(
    root: Path,
    default_host: str,
    config: LintConfig,
    seen_files: set[Path],
    result: DiscoveryResult,
    *,
    check_misnamed_children: bool = True,
) -> None:
    """Recursively scan a directory for SKILL.md files and misnamed skill folders."""
    if not root.is_dir():
        return

    found_skill_dirs: set[Path] = set()
    visited_dirs: set[Path] = set()
    resolved_dirs: dict[Path, Path] = {}

    for dirpath, dirnames, filenames in os.walk(root, followlinks=True):
        current = Path(dirpath)
        current_resolved = resolved_dirs.get(current)
        if current_resolved is None:
            try:
                current_resolved = current.resolve()
            except OSError:
                dirnames[:] = []
                continue
            resolved_dirs[current] = current_resolved

        # Cycle guard for symlinked directories
        if current_resolved in visited_dirs:
            dirnames[:] = []
            continue
        visited_dirs.add(current_resolved)

        # Prune ignored/non-source/already-visited directories in-place
        pruned: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIR_NAMES:
                continue
            if d == ".system" and not config.include_system:
                continue
            child_path = current / d
            if config.is_ignored_path(child_path):
                continue
            try:
                child_resolved = child_path.resolve()
            except OSError:
                continue
            resolved_dirs[child_path] = child_resolved
            if child_resolved in visited_dirs:
                continue
            pruned.append(d)
        dirnames[:] = pruned

        for fname in sorted(filenames):
            if not _is_skill_markdown(fname):
                continue
            # Record both resolved and apparent skill dir before skip/dedup checks
            found_skill_dirs.add(current_resolved)
            found_skill_dirs.add(current)

            fpath = current / fname
            if config.is_ignored_path(fpath):
                continue
            resolved = fpath.resolve()
            if resolved in seen_files:
                continue
            seen_files.add(resolved)

            host, is_system = _infer_host(fpath, default_host)
            if is_system and not config.include_system:
                continue

            doc = parse_skill_file(
                fpath,
                host,
                is_system=is_system,
                actual_filename=fname,
                resolved_path=resolved,
                scan_root=root,
            )
            result.skills.append(doc)

    if not check_misnamed_children:
        return

    # Precompute all ancestor directories of discovered skill dirs once (O(1) lookup)
    found_ancestors: set[Path] = set()
    for sdir in found_skill_dirs:
        for anc in sdir.parents:
            if anc in found_ancestors:
                break
            found_ancestors.add(anc)

    # Check direct child directories of `root` (and `root/synced/<workspace>/`) for missing/misnamed SKILL.md
    check_parents = [root]
    synced_dir = root / "synced"
    if synced_dir.is_dir():
        try:
            for ws in sorted(synced_dir.iterdir()):
                if ws.is_dir() and ws.name not in SKIP_DIR_NAMES:
                    check_parents.append(ws)
        except OSError:
            pass

    for parent in check_parents:
        try:
            children = sorted(parent.iterdir())
        except OSError:
            continue
        for child in children:
            if not child.is_dir():
                continue
            cname = child.name
            if cname in SKIP_DIR_NAMES or cname.lower() in NON_SKILL_CONTAINERS or cname.startswith("."):
                continue
            if config.is_ignored_path(child):
                continue

            child_resolved = resolved_dirs.get(child)
            if child_resolved is None:
                try:
                    child_resolved = child.resolve()
                except OSError:
                    continue
                resolved_dirs[child] = child_resolved
            if child in found_skill_dirs or child_resolved in found_skill_dirs:
                continue

            # Skip if this child directory contains nested skills underneath it
            if child_resolved in found_ancestors or child in found_ancestors:
                continue

            # Inspect entries inside this directory (following symlinks for valid SKILL.md)
            try:
                with os.scandir(child) as entries:
                    child_entries = list(entries)
            except OSError:
                continue

            # Explicitly skip any child containing a valid SKILL.md (direct or symlinked)
            if any(_is_skill_markdown(e.name) and e.is_file() for e in child_entries):
                continue

            child_files = [e.name for e in child_entries if e.is_file()]

            candidates = sorted(f for f in child_files if _is_misnamed_skill_candidate(f))
            # Flag if there is a suspiciously named skill file OR any markdown/script file in a skills root
            if candidates or any(f.lower().endswith(".md") for f in child_files):
                host, _ = _infer_host(child, default_host)
                result.misnamed_dirs.append(
                    MisnamedSkillDir(
                        skill_dir=child,
                        host=host,
                        candidates=candidates or sorted(f for f in child_files if f.lower().endswith(".md")),
                    )
                )


def discover(
    paths: list[Path],
    *,
    scan_all: bool,
    config: LintConfig,
    home: Path | None = None,
) -> DiscoveryResult:
    """Discover skills and instruction files from explicit paths and/or user home harness."""
    result = DiscoveryResult()
    seen_skills: set[Path] = set()
    seen_instructions: set[Path] = set()
    seen_mcp: set[Path] = set()

    if scan_all:
        for skill_root, host in get_home_skill_roots(home):
            if skill_root.is_dir() and not config.is_ignored_path(skill_root):
                result.scanned_roots.append(str(skill_root))
                _scan_skills_tree(
                    skill_root,
                    host,
                    config,
                    seen_skills,
                    result,
                    check_misnamed_children=True,
                )

        for inst_file, host in get_home_instruction_files(home):
            if inst_file.is_file() and not config.is_ignored_path(inst_file):
                resolved = inst_file.resolve()
                if resolved not in seen_instructions:
                    seen_instructions.add(resolved)
                    result.scanned_roots.append(str(inst_file))
                    result.instructions.append(parse_instruction_file(inst_file, host, "global"))

        for mcp_file, host in get_home_mcp_configs(home):
            if mcp_file.is_file() and not config.is_ignored_path(mcp_file):
                resolved = mcp_file.resolve()
                if resolved not in seen_mcp:
                    doc = parse_mcp_config_file(mcp_file, host, "global")
                    if doc is not None:
                        seen_mcp.add(resolved)
                        result.mcp_configs.append(doc)

    for raw_path in paths:
        target = raw_path.expanduser()
        if not target.exists():
            raise FileNotFoundError(f"Path does not exist: {raw_path}")

        if config.is_ignored_path(target):
            continue

        result.scanned_roots.append(str(target))

        if target.is_file():
            resolved = target.resolve()
            actual_name = _actual_entry_name(target)
            if _is_skill_markdown(actual_name):
                if resolved not in seen_skills:
                    seen_skills.add(resolved)
                    host, is_system = _infer_host(target, "workspace")
                    _parts = target.parts
                    if ".." in _parts:
                        _last_dd = len(_parts) - 1 - _parts[::-1].index("..")
                        _prefix = Path(*_parts[: _last_dd + 1])
                        _rest = _parts[_last_dd + 1 :]
                        try:
                            _res_prefix = _prefix.resolve()
                            _abs_target = _res_prefix.joinpath(*_rest) if _rest else _res_prefix
                        except (OSError, RuntimeError):
                            _abs_target = Path(os.path.abspath(target))
                    else:
                        _abs_target = Path(os.path.abspath(target))
                    _skill_dir = _abs_target.parent
                    result.skills.append(
                        parse_skill_file(
                            target,
                            host,
                            is_system=is_system,
                            actual_filename=actual_name,
                            resolved_path=resolved,
                            scan_root=None if _skill_dir.parent == _skill_dir else _skill_dir.parent,
                        )
                    )
            elif _is_mcp_config_filename(actual_name):
                if resolved not in seen_mcp:
                    host, _ = _infer_host(target, "workspace")
                    doc = parse_mcp_config_file(target, host, "workspace")
                    if doc is not None:
                        seen_mcp.add(resolved)
                        result.mcp_configs.append(doc)
            else:
                if resolved not in seen_instructions:
                    seen_instructions.add(resolved)
                    host, _ = _infer_host(target, "workspace")
                    for fname, fhost in WORKSPACE_INSTRUCTION_FILES:
                        if target.name.lower() == fname.lower():
                            host = fhost
                            break
                    result.instructions.append(parse_instruction_file(target, host, "workspace"))
            continue

        # Target is a directory.
        # Check if it's a workspace root containing instruction files or nested skill folders
        is_explicit_skills_root = target.name.lower() == "skills"
        with os.scandir(target) as entries:
            has_direct_skill_md = any(
                entry.is_file() and _is_skill_markdown(entry.name)
                for entry in entries
            )

        # Pick up workspace-level instruction files (CLAUDE.md, AGENTS.md, GEMINI.md, .cursorrules)
        for fname, fhost in WORKSPACE_INSTRUCTION_FILES:
            candidate = target / fname
            if candidate.is_file() and not config.is_ignored_path(candidate):
                resolved = candidate.resolve()
                if resolved not in seen_instructions:
                    seen_instructions.add(resolved)
                    result.instructions.append(parse_instruction_file(candidate, fhost, "workspace"))

        # Pick up workspace-level MCP server configs (.mcp.json, mcp.json, .vscode/mcp.json)
        for rel_mcp in (".mcp.json", "mcp.json", ".vscode/mcp.json"):
            mcp_cand = target / rel_mcp
            if mcp_cand.is_file() and not config.is_ignored_path(mcp_cand):
                resolved = mcp_cand.resolve()
                if resolved not in seen_mcp:
                    doc = parse_mcp_config_file(mcp_cand, "workspace", "workspace")
                    if doc is not None:
                        seen_mcp.add(resolved)
                        result.mcp_configs.append(doc)

        # Check known workspace skill subdirectories first (so we detect misnamed folders cleanly)
        found_known_subdir = False
        if not has_direct_skill_md and not is_explicit_skills_root:
            for rel_sub, sub_host in WORKSPACE_SKILL_SUBDIRS:
                sub_path = target / rel_sub
                if sub_path.is_dir() and not config.is_ignored_path(sub_path):
                    found_known_subdir = True
                    _scan_skills_tree(
                        sub_path,
                        sub_host,
                        config,
                        seen_skills,
                        result,
                        check_misnamed_children=True,
                    )

        # Also scan target recursively for any SKILL.md files not yet seen
        _scan_skills_tree(
            target,
            _infer_host(target, "workspace")[0],
            config,
            seen_skills,
            result,
            check_misnamed_children=is_explicit_skills_root and not has_direct_skill_md,
        )

        # If target itself looks like a single skill dir with a misnamed file (no SKILL.md & no known subdirs)
        if not has_direct_skill_md and not found_known_subdir and not is_explicit_skills_root:
            target_resolved = target.resolve()
            if not any(
                target_resolved in (s.resolved_path.parent if s.resolved_path is not None else s.skill_dir.resolve()).parents
                or (s.resolved_path.parent if s.resolved_path is not None else s.skill_dir.resolve()) == target_resolved
                for s in result.skills
            ):
                try:
                    with os.scandir(target) as entries:
                        root_files = [e.name for e in entries if e.is_file()]
                except OSError:
                    root_files = []
                misnamed = sorted(f for f in root_files if f.lower().endswith("skill.md") and f.lower() != "skill.md")
                if misnamed:
                    host, _ = _infer_host(target, "workspace")
                    result.misnamed_dirs.append(
                        MisnamedSkillDir(skill_dir=target, host=host, candidates=misnamed)
                    )

    # Sort deterministically for stable output and CI diffs
    result.skills.sort(key=lambda s: (s.host, s.display_name.lower(), str(s.path).lower()))
    result.instructions.sort(key=lambda i: (i.scope, i.host, str(i.path).lower()))
    result.misnamed_dirs.sort(key=lambda m: (m.host, str(m.skill_dir).lower()))
    return result
