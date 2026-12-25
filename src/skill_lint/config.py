"""Configuration loading and defaults for skill-lint."""

from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class LintConfig:
    """Configurable thresholds and rule filters."""

    # Frontmatter description bounds (characters)
    min_description_chars: int = 30
    max_description_chars: int = 1024
    advisory_description_chars: int = 700

    # Body size bounds
    min_body_words: int = 25
    max_skill_lines: int = 500
    max_skill_tokens: int = 3500

    # Always-loaded instruction file bounds (estimated tokens)
    warn_instruction_tokens: int = 1500
    error_instruction_tokens: int = 3500

    # Combined always-loaded harness budget (skill metadata + instruction files)
    warn_always_loaded_tokens: int = 6000

    # MCP server config limits
    max_mcp_servers_per_host: int = 8
    est_tokens_per_mcp_server: int = 350

    # Optional minimum health score gate (0-100; None disables)
    min_score: int | None = None

    # Competing trigger overlap threshold (0.0 - 1.0)
    overlap_threshold: float = 0.42

    # Repeated rule block detection
    min_duplicate_rule_words: int = 14

    # Feature flags
    include_system: bool = False
    diff_drift: bool = False
    strict: bool = False

    # Ignored rule IDs and path substrings
    ignore_rules: set[str] = field(default_factory=set)
    ignore_paths: list[str] = field(default_factory=list)

    @classmethod
    def load(cls, config_path: Path | None = None, search_dir: Path | None = None) -> "LintConfig":
        """Load configuration from an explicit file or auto-discovered `.skill-lint.json`."""
        cfg = cls()
        candidate: Path | None = config_path
        if candidate is None and search_dir is not None:
            default_file = search_dir / ".skill-lint.json"
            if default_file.is_file():
                candidate = default_file
        if candidate is None:
            return cfg
        if not candidate.is_file():
            if config_path is not None:
                raise ValueError(f"Config file not found: {candidate}")
            return cfg

        try:
            raw = json.loads(candidate.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Failed to parse config file {candidate}: {exc}") from exc

        if not isinstance(raw, dict):
            raise ValueError(f"Config file {candidate} must contain a JSON object.")

        cfg.apply_dict(raw)
        return cfg

    def apply_dict(self, data: dict[str, Any]) -> None:
        """Apply validated dictionary overrides."""
        int_fields = {
            "min_description_chars",
            "max_description_chars",
            "advisory_description_chars",
            "min_body_words",
            "max_skill_lines",
            "max_skill_tokens",
            "warn_instruction_tokens",
            "error_instruction_tokens",
            "warn_always_loaded_tokens",
            "max_mcp_servers_per_host",
            "est_tokens_per_mcp_server",
            "min_score",
            "min_duplicate_rule_words",
        }
        float_fields = {"overlap_threshold"}
        bool_fields = {"include_system", "diff_drift", "strict"}

        for key, value in data.items():
            if key in int_fields and isinstance(value, int) and not isinstance(value, bool):
                setattr(self, key, value)
            elif key in float_fields and isinstance(value, (int, float)) and not isinstance(value, bool):
                setattr(self, key, float(value))
            elif key in bool_fields and isinstance(value, bool):
                setattr(self, key, value)
            elif key == "ignore_rules" and isinstance(value, list):
                self.ignore_rules.update(str(r).upper().strip() for r in value if str(r).strip())
            elif key == "ignore_paths" and isinstance(value, list):
                self.ignore_paths.extend(str(p).strip() for p in value if str(p).strip())

    def is_ignored_rule(self, rule_id: str) -> bool:
        return rule_id.upper() in self.ignore_rules

    def is_ignored_path(self, path: Path) -> bool:
        if not self.ignore_paths:
            return False
        norm = path.as_posix().lower()
        name = path.name.lower()
        for raw_pat in self.ignore_paths:
            pat = raw_pat.replace("\\", "/").lower()
            if any(ch in pat for ch in ("*", "?", "[")):
                if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(norm, f"*/{pat}") or fnmatch.fnmatch(name, pat):
                    return True
            elif pat in norm:
                return True
        return False
