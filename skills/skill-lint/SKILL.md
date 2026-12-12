---
name: skill-lint
description: >-
  Audit and lint AI agent skills (SKILL.md) and always-loaded instruction files
  (CLAUDE.md, AGENTS.md, GEMINI.md) across Antigravity, Claude Code, and Codex.
  Use when checking for skill drift, competing triggers, bloated context budgets,
  misnamed skill files, broken relative references, or hardcoded local paths.
---

# Skill Lint — Read-Only AI Harness Auditor

Run deterministic static checks against a repository or a user's full multi-host AI skill library without modifying any live skills.

## Non-Negotiable Safety Rule

- **Read-only by default:** Never edit, merge, rename, or delete a user's skills or instruction files during an audit.
- Present the generated findings and 6-way Change Register (`Keep`, `One home`, `Load later`, `Make it a check`, `Probation`, `Retire`) and wait for explicit human approval before applying any cleanup.

## Workflow

1. **Choose scan scope:**
   - Single repo or skill folder: `skill-lint <path>`
   - Full local multi-host harness (`~/.gemini`, `~/.claude`, `~/.codex`, `~/.agents`): `skill-lint --all`
   - Include unified diffs for drifted cross-host copies: add `--diff-drift`
   - Include vendor-managed `.system` skills: add `--include-system`

2. **Generate the audit report:**
   - Terminal summary for fast review:
     ```bash
     skill-lint --all --diff-drift
     ```
   - Markdown Harness Audit & Change Register for review or archival:
     ```bash
     skill-lint --all --diff-drift --format markdown --output harness-audit.md
     ```
   - Strict CI check on a repository's skills:
     ```bash
     skill-lint . --strict
     ```

3. **Triage findings with the user:**
   - Fix `ERROR` items first: broken/misnamed `SKILL.md` (`SL007`), schema errors (`SL001`–`SL004`), drifted duplicates (`SL201`), broken local links (`SL401`), or leaked tokens (`SL404`).
   - Review `WARNING` items next: oversized always-loaded budgets (`SL101`–`SL103`), identical multi-host copies (`SL202`), competing triggers (`SL301`), and hardcoded user paths (`SL402`).

## Proof of Done

- Command completes cleanly and reports exact counts of skills, instruction files, always-loaded estimated tokens, errors, and warnings.
- Every finding is mapped to a concrete file path and actionable recommendation.
- Zero live skill files were modified without explicit approval.
