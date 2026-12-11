# CLAUDE.md — Convoy

Project instructions for Claude Code. Persistent project knowledge lives in
`.claude/memory/` (local-only, gitignored) — read its `MEMORY.md` index first.

## What this is
An **internal orchestration tool** for organizations running Check Point firewalls.
It coordinates Check Point's **Central Deployment Tool (CDT)** (and CPUSE on
individual Gaia hosts) to deploy patches and upgrades — hotfixes, Jumbo Hotfix
Accumulators, and major-version upgrades — across fleets of **Security Management
Servers and firewalls**. It is a **defensive, operational** tool for
authorized maintenance on infrastructure the operator owns.

## Stack
Python 3.11+, `src/` layout. Typer (CLI), Pydantic v2 (config/inventory), Paramiko
(SSH to Gaia), httpx (Gaia REST + Management API), Rich, structlog, tenacity.
Tooling: pytest, ruff, mypy.

## Layout
- `src/convoy/` — package
- `tests/` — pytest suite
- `examples/` — `*.example.yaml` inventory/config templates (only these are tracked)

## Working here — read before you code
- **This repo is public.** Never commit secrets, real inventories, CDT plans,
  logs, or run reports. Only `*.example.*` templates are tracked. Keep `.gitignore`
  and `.claudeignore` updated when new sensitive artifact types appear. Never name
  internal hosts, accounts or paths in comments, docs or the CHANGELOG.
- **This touches production firewalls.** Honor the operational safety rules —
  dry-run by default, cluster-aware ordering, health gating, bounded blast radius,
  rollback path, full audit logging.
- Keep CDT/CPUSE wrappers thin (execute + parse). Sequencing and safety decisions
  belong in `orchestrator.py` / `checks.py`, where they are unit-testable without
  live gear.

## Common commands
```bash
pip install -e ".[dev,web]" # install with dev + web extras (tests need both)
pytest                      # run tests
ruff check . && ruff format .
mypy src
convoy --help      # CLI entrypoint (once installed)
```

## Maintaining memory
When you learn a durable project fact, add/update a file in `.claude/memory/` and
index it in its `MEMORY.md` — one fact per file, with frontmatter. Memory is
not published, so never point code comments or docs at it.
