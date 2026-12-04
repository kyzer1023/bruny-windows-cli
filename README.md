# Bruny Windows CLI

Native Windows port of the [`bruny`](https://bruny.dev) command-line tool.

## Background

Official Bruny CLI releases currently ship only for macOS (`darwin`) and Linux (`linux`), requiring Windows users to run inside WSL. This project builds a first-class, native Windows CLI implementation covering the full Bruny CLI command surface and APIs.

## Official Documentation

- Docs & CLI reference: https://docs.bruny.dev/
- WebSocket API (`exec`, `shell`, `attach`, `tcp`): https://docs.bruny.dev/websockets
- Official POSIX installer: https://bruny.dev/install

## Command Surface (Reference)

- Auth & account: `login`, `logout`, `whoami`
- Machine lifecycle: `list`/`ls`, `create`, `pause`/`stop`, `resume`/`start`, `set`, `delete`/`rm`
- Interactive & remote execution: `ssh`, `ssh-config`, `attach`, `exec`
- File sync: `push`, `pull`
- Port forwarding / public links: `host` (`host NAME PORT`, `host list`, `host rm NAME PORT`)
- Self-update & version: `update`, `version`

## Development Workflow

See [AGENTS.md](./AGENTS.md) for the orchestration model, model-routing policy, and review rules.
