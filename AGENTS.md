# AGENTS.md — Bruny Windows CLI

## Orchestration Hierarchy

1. **Executive Reporter (Top-Level Thread — Gemini 4 Neon / `antigravity`):**
   - Acts as the high-level status overview reporter to the user.
   - Tracks milestones, summarizes progress concisely, and surfaces only high-value decisions or blockers to the user.
   - Delegates planning, architecture, implementation, and verification orchestration to **Claude Opus 5.5 orchestrators** via `delegate_task`.
   - Does not perform deep hands-on coding directly.

2. **Implementation & Planning Orchestrators (`claudeAgent/claude-opus-5-5`):**
   - Spawned via `delegate_task` with explicit standard speed (`fastMode: false`).
   - Own detailed specification, architecture, implementation, testing, and Windows-native verification (ConPTY, Windows OpenSSH, PowerShell/CMD piping, file paths, credential storage, installer packaging).
   - Delegate first-opinion code and PR reviews to `codex/gpt-6.2-astra`.

3. **First-Opinion Code & PR Reviewer (`codex/gpt-6.2-astra`):**
   - Used as the first-opinion reviewer for code changes and PRs instead of Opus.
   - Opus (`claudeAgent/claude-opus-5-5`, `fastMode: false`) may be used for prose/docs or as a second-opinion reviewer when needed.

## Mandatory Policies

- **Model Speed:** Always use standard speed for Claude Code, Antigravity, and all other non-OpenAI models. Explicitly pass `fastMode: false` on `claudeAgent`. Enable `priority` or `ultrafast` only for OpenAI models that advertise those tiers.
- **Code & PR Review:** Always use `codex/gpt-6.2-astra` as the first-opinion reviewer.
- **Heavy Linux / WSL Offload:** Never run heavy Linux/WSL workloads on local Windows WSL. Offload heavy Linux tasks to BoxCompute cloud VMs via `bxc` and stop/delete VMs immediately when finished. Run native Windows builds and tests natively on the Windows host.

## Authoritative References

- Bruny Docs: https://docs.bruny.dev/
- Bruny WebSocket API: https://docs.bruny.dev/websockets
- Official POSIX Install Script: https://bruny.dev/install
- Checksums / Release Targets: https://app.bruny.dev/cli/SHA256SUMS
