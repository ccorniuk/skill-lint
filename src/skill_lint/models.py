"""Core data models for skill-lint."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

Severity = Literal["error", "warning", "info"]

SEVERITY_ORDER: dict[Severity, int] = {
    "error": 0,
    "warning": 1,
    "info": 2,
}


@dataclass(frozen=True)
class RuleMeta:
    """Metadata describing a lint rule."""

    rule_id: str
    default_severity: Severity
    category: str
    title: str
    remediation_tag: str


@dataclass
class SkillDoc:
    """Parsed representation of a SKILL.md file."""

    path: Path
    skill_dir: Path
    host: str
    raw_text: str
    has_frontmatter: bool
    frontmatter_closed: bool
    frontmatter: dict[str, Any]
    frontmatter_raw: str
    body: str
    body_start_line: int
    line_count: int
    word_count: int
    est_tokens: int
    frontmatter_est_tokens: int
    content_hash: str
    is_system: bool = False
    actual_filename: str = "SKILL.md"
    yaml_errors: list[tuple[int, str]] = field(default_factory=list)
    resolved_path: Path | None = None
    scan_root: Path | None = None

    @property
    def name(self) -> str:
        val = self.frontmatter.get("name", "")
        return val.strip() if isinstance(val, str) else ""

    @property
    def description(self) -> str:
        val = self.frontmatter.get("description", "")
        return val.strip() if isinstance(val, str) else ""

    @property
    def display_name(self) -> str:
        return self.name or self.skill_dir.name


@dataclass
class InstructionDoc:
    """Always-loaded root or global instruction document (CLAUDE.md, AGENTS.md, etc.)."""

    path: Path
    host: str
    scope: Literal["global", "workspace"]
    raw_text: str
    line_count: int
    word_count: int
    est_tokens: int
    content_hash: str


@dataclass
class MisnamedSkillDir:
    """A directory under a skills root that is missing a properly named SKILL.md."""

    skill_dir: Path
    host: str
    candidates: list[str] = field(default_factory=list)


@dataclass
class McpConfigDoc:
    """Discovered MCP server configuration file (.mcp.json, mcp_config.json, etc.)."""

    path: Path
    host: str
    scope: Literal["global", "workspace"]
    raw_text: str
    servers: dict[str, Any] = field(default_factory=dict)
    parse_error: str | None = None


@dataclass
class Finding:
    """A single lint diagnostic."""

    rule_id: str
    severity: Severity
    message: str
    path: Path | None = None
    line: int | None = None
    skill_name: str | None = None
    host: str | None = None
    suggestion: str | None = None
    decision_hint: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "message": self.message,
            "path": str(self.path) if self.path else None,
            "line": self.line,
            "skill_name": self.skill_name,
            "host": self.host,
            "suggestion": self.suggestion,
            "decision_hint": self.decision_hint,
            "details": self.details,
        }


@dataclass
class OverlapPair:
    """Pair of distinct skills with competing activation descriptions."""

    skill_a: str
    host_a: str
    path_a: Path
    skill_b: str
    host_b: str
    path_b: Path
    score: float
    shared_terms: list[str]


@dataclass
class DriftGroup:
    """Duplicate skill name installed across multiple locations."""

    skill_name: str
    entries: list[SkillDoc]
    drifted: bool
    diff_preview: str = ""


@dataclass
class AuditReport:
    """Complete output of a skill-lint run."""

    scanned_roots: list[str]
    skills: list[SkillDoc]
    instructions: list[InstructionDoc]
    misnamed_dirs: list[MisnamedSkillDir]
    findings: list[Finding]
    overlaps: list[OverlapPair]
    drift_groups: list[DriftGroup]
    always_loaded_tokens: int
    skill_metadata_tokens: int
    instruction_tokens: int
    mcp_configs: list[McpConfigDoc] = field(default_factory=list)
    mcp_server_count: int = 0
    health_score: int = 100

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "error")

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "warning")

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "info")

    def to_dict(self) -> dict[str, Any]:
        return {
            "summary": {
                "scanned_roots": self.scanned_roots,
                "skills_count": len(self.skills),
                "instructions_count": len(self.instructions),
                "mcp_configs_count": len(self.mcp_configs),
                "mcp_servers_count": self.mcp_server_count,
                "misnamed_dirs_count": len(self.misnamed_dirs),
                "health_score": self.health_score,
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
                "always_loaded_est_tokens": self.always_loaded_tokens,
                "skill_metadata_est_tokens": self.skill_metadata_tokens,
                "instruction_est_tokens": self.instruction_tokens,
            },
            "skills": [
                {
                    "name": s.display_name,
                    "host": s.host,
                    "path": str(s.path),
                    "lines": s.line_count,
                    "words": s.word_count,
                    "est_tokens": s.est_tokens,
                    "frontmatter_est_tokens": s.frontmatter_est_tokens,
                    "is_system": s.is_system,
                }
                for s in self.skills
            ],
            "instructions": [
                {
                    "host": i.host,
                    "scope": i.scope,
                    "path": str(i.path),
                    "lines": i.line_count,
                    "words": i.word_count,
                    "est_tokens": i.est_tokens,
                }
                for i in self.instructions
            ],
            "drift_groups": [
                {
                    "skill_name": g.skill_name,
                    "drifted": g.drifted,
                    "locations": [
                        {"host": e.host, "path": str(e.path), "hash": e.content_hash[:12]}
                        for e in g.entries
                    ],
                }
                for g in self.drift_groups
            ],
            "overlaps": [
                {
                    "skill_a": o.skill_a,
                    "host_a": o.host_a,
                    "skill_b": o.skill_b,
                    "host_b": o.host_b,
                    "score": round(o.score, 3),
                    "shared_terms": o.shared_terms,
                }
                for o in self.overlaps
            ],
            "findings": [f.to_dict() for f in self.findings],
        }
