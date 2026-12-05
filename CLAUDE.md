# TrafficDiff CLI — Claude Code rules
Source of truth: SPEC.md (never edit it) + this file.

## Workspace isolation
- Work only inside this directory. Never read, scan or modify parent folders or external repos.
- Never delete, move or alter files outside this project.
- Ignore unrelated global skills, MCP servers, security/bug-bounty playbooks.

## Passive only
- Input is local HAR (.har) files only. No HTTP client, replay, fuzzing, crawling, payloads or LLM/API calls.
- Tests use synthetic fixtures in tests/fixtures/ only, never real captures.
- Phase A redaction runs before SQLite persistence (import -> redactor -> storage, wired in cli).
  Keep importer pure: it must not import redactor.

## Module order (one per turn, do not reorder)
1 config, 2 importer, 3 storage, 4 inventory, 5 redactor (Phase A),
6 normalizer (Phase B), 7 differ, 8 dedup, 9 exporter, 10 cli

## Workflow
- Start of each turn: `git log --oneline -n 5` to find the last finished module.
- Only read/create fixtures needed for the active module.
- Test: `pytest -q`
- Commit gate: only when pytest passes: `git add -A && git commit -m "feat(<module>): <summary>"`
- Stop after each module and wait for approval.
- Keep output compact.
