# skill-lint

**A fast, zero-dependency linter and read-only harness auditor for AI agent skills (`SKILL.md`, `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) across Antigravity, Claude Code, and OpenAI Codex.**

No LLM API key required. No third-party runtime dependencies. Never modifies your files.

---

## Why This Exists

Once you accumulate 10, 20, or 50+ AI skills across Claude Code, Codex, and Antigravity, things start failing quietly:

- A skill file gets named `my-skill-SKILL.md` or lowercase `skill.md` and silently never loads.
- The same skill gets copied into `~/.claude/skills` and `~/.codex/skills`, then one copy gets edited and **drifts out of sync**.
- Two skills have overlapping descriptions and fight each other for activation.
- Always-loaded skill descriptions and bloated `CLAUDE.md` / `AGENTS.md` files quietly burn thousands of tokens before you type a single word.
- A skill you want to share publicly still contains hardcoded `C:\Users\...` paths, broken `references/...` links, or host-locked hooks.

`skill-lint` catches all of that deterministically in under a second—locally or in GitHub Actions CI.

---

## Quickstart

Requires **Python 3.9+** (zero external packages).

```bash
# Install directly from GitHub
pip install git+https://github.com/ccorniuk/skill-lint.git

# Or clone and install editable
git clone https://github.com/ccorniuk/skill-lint.git
cd skill-lint
pip install --no-deps -e .
```

### Run It

```bash
# Lint the current repository (skills/, .claude/skills, .agents/skills, CLAUDE.md, AGENTS.md, GEMINI.md)
skill-lint .

# Audit your entire local multi-host harness (~/.gemini, ~/.claude, ~/.codex, ~/.agents)
skill-lint --all

# Include unified diffs when duplicate skills have drifted across hosts
skill-lint --all --diff-drift

# Generate a read-only Markdown Harness Audit & 6-Decision Change Register
skill-lint --all --diff-drift --format markdown --output harness-audit.md

# Strict mode for CI (fail on warnings as well as errors)
skill-lint . --strict

# JSON output for automation
skill-lint . --format json

# List all built-in rules
skill-lint --list-rules
```

> **Windows tip:** If your Python `Scripts` folder isn't on `PATH`, run `python -m skill_lint` instead of `skill-lint`.

---

## Example Output

```text
skill-lint audit report
====================================================================
Skills scanned      : 14 (agents: 1, antigravity: 1, claude: 6, codex: 6)
Instruction files   : 3
Misnamed skill dirs : 1
Always-loaded budget: ~2,940 est. tokens (descriptions: ~1,120 + instructions: ~1,820)
--------------------------------------------------------------------
[ERROR] SL007  ~/.agents/skills/coach
       Skill directory 'coach' has no `SKILL.md` (found: ai-coach-SKILL.md). Hosts will silently skip this skill.
       -> [One home] Rename the primary skill file in 'coach' to exact-case `SKILL.md`, or remove the orphaned folder.
[ERROR] SL201  ~/.claude/skills/intake/SKILL.md
       Skill 'intake' exists in 2 places and HAS DRIFTED (+14/-6 lines between first two copies)
       -> [One home] Pick one canonical home (e.g. `.agents/skills/<name>`), reconcile differences, and remove or symlink stale copies.
[WARN] SL301  ~/.claude/skills/tiktok/SKILL.md
       Competing triggers (58% similarity): 'tiktok' [claude] vs 'tiktok-adapter' [claude-synced] (shared terms: tiktok, caption, hook, video, short).
       -> [One home / Probation] Clarify non-overlapping 'Use when / Don't use for' boundaries, or merge into one skill.
--------------------------------------------------------------------
Summary: 2 error(s), 1 warning(s), 0 info
```

---

## Using With Your AI Agent (Antigravity, Claude Code, Codex)

This repo follows a **3-layer cross-agent layout**:

1. **Deterministic Core (`src/skill_lint/`):** Plain Python CLI that works with or without an AI agent.
2. **Portable Skill (`skills/skill-lint/SKILL.md`):** Follows the Open Agent Skills format with zero host-locked tool names.
3. **Thin Repo Adapters (`AGENTS.md`, `CLAUDE.md`):** Minimal pointers for contributors working inside the repo.

### Install the Skill Into Any Host

Copy `skills/skill-lint/` into your host's skill directory:

| Host | Skill Directory |
| :--- | :--- |
| **Antigravity** | `~/.gemini/config/skills/skill-lint/` (or `.agents/skills/skill-lint/`) |
| **Claude Code** | `~/.claude/skills/skill-lint/` (or `.claude/skills/skill-lint/`) |
| **OpenAI Codex** | `~/.codex/skills/skill-lint/` (or `.agents/skills/skill-lint/`) |
| **Shared Standard** | `~/.agents/skills/skill-lint/` |

Then ask your agent: *"Audit my local AI skills with `skill-lint` and give me a read-only change register."*

---

## Rule Catalog

| Rule | Severity | Category | What It Checks |
| :--- | :--- | :--- | :--- |
| `SL001` | `ERROR` | Schema | Missing or unclosed YAML frontmatter (`--- ... ---`) |
| `SL002` | `ERROR` | Schema | Missing `name` or invalid kebab-case slug (`a-z`, `0-9`, `-`, max 64 chars) |
| `SL003` | `WARN` | Schema | Parent directory name does not match frontmatter `name` |
| `SL004` | `ERROR` | Schema | Missing or empty `description` in frontmatter |
| `SL005` | `WARN` / `INFO` | Schema | Description too short (`< 30` chars), over spec limit (`> 1024`), or verbose (`> 700` info) |
| `SL006` | `WARN` | Schema | Empty or stub skill body (`< 25` words) |
| `SL007` | `ERROR` | Schema | Misnamed or missing `SKILL.md` (catches `my-skill-SKILL.md` and lowercase `skill.md` on Windows/macOS) |
| `SL101` | `WARN` | Budget | Oversized `SKILL.md` body (`> 500` lines or `> 3,500` est. tokens) — split static tables into `references/` |
| `SL102` | `WARN` / `ERROR` | Budget | Oversized always-loaded instruction file (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`) |
| `SL103` | `WARN` | Budget | Per-host always-loaded context overhead (skill descriptions + instruction files) exceeds budget |
| `SL201` | `ERROR` | Drift | Same skill `name` installed in multiple locations with **different content** |
| `SL202` | `WARN` | Drift | Same skill `name` duplicated identically across multiple hosts (future drift risk) |
| `SL301` | `WARN` | Overlap | Competing trigger descriptions between two distinct skills (deterministic TF-IDF cosine + shared domain terms) |
| `SL302` | `INFO` | Overlap | Substantial instruction rule repeated verbatim across multiple files |
| `SL401` | `ERROR` | Portability | Broken relative link or `references/` / `scripts/` path inside `SKILL.md` |
| `SL402` | `WARN` | Portability | Hardcoded local user or drive path (`C:\Users\<name>`, `/Users/<name>`, `/home/<name>`, `E:\...`) |
| `SL403` | `INFO` | Portability | Host-specific tools or hooks (`SessionStart`, `PreToolUse`, `TodoWrite`, `invoke_subagent`, `mcp__*`) |
| `SL404` | `ERROR` | Safety | Potential hardcoded API key, token, or private key block |
| `SL501` | `ERROR` | MCP | Malformed `.mcp.json` / MCP config or hardcoded credential inside MCP `env`/`headers` |
| `SL502` | `WARN` | MCP | High MCP server count on a host (`> 8` default), adding always-loaded tool-schema overhead |

### Markdown Harness Audit Register

Running `--format markdown` maps every finding into a read-only **6-Decision Change Register** so a human reviews every change before touching live configurations:

- **Keep** — distinct, current, working
- **One home** — consolidate duplicates, fix drift, or rename misnamed files
- **Load later** — move heavy reference material out of always-loaded files into on-demand docs
- **Make it a check** — fix schema, broken references, or vague triggers
- **Probation** — overlapping or unclear skill; test before deciding
- **Retire** — obsolete, stub, or unsafe

---

## Configuration (`.skill-lint.json`)

Place a `.skill-lint.json` in your repository root (or pass `--config path/to/config.json`) to override thresholds or ignore rules:

```json
{
  "max_skill_lines": 500,
  "max_skill_tokens": 3500,
  "warn_always_loaded_tokens": 6000,
  "overlap_threshold": 0.42,
  "ignore_rules": ["SL403"],
  "ignore_paths": ["archive/", "vendor/"]
}
```

See [`.skill-lint.json.example`](./.skill-lint.json.example) for all options.

---

## GitHub Actions CI

Use the built-in composite GitHub Action directly (no `pip install` needed):

```yaml
- name: Lint agent skills and MCP configs
  uses: ccorniuk/skill-lint@v0.2.0
  with:
    path: "."
    strict: "true"
    min-score: "85"
```

Or run via CLI:

```yaml
- name: Lint agent skills
  run: |
    pip install git+https://github.com/ccorniuk/skill-lint.git
    skill-lint . --strict --min-score 85
```

---

## Development

```bash
python -m pip install --no-deps -e .
python -m unittest discover -s tests -v
skill-lint . --strict
```

## License

MIT — see [LICENSE](./LICENSE).
