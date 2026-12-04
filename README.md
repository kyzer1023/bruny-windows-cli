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

## File sync

`bruny push NAME PATH [TO]` copies a local file or directory into a directory on the machine. `bruny pull NAME PATH [TO]` copies in the opposite direction. The default destination is the machine's home directory for a push and the current local directory for a pull. A trailing slash on the source copies the directory's contents.

```powershell
bruny push dev .\src\ ~/project --exclude '*.tmp' --dry-run
bruny pull dev ~/project/ .\download --exclude cache
```

Use `--delete` to remove destination-only entries within the copied tree. Excludes protect matching entries on both sides. The client reports names that Windows cannot represent before copying. Use `--exclude` to omit those names. Large transfers use the reserved `.bruny-part` suffix for staging and can resume when you rerun the command.

Sync copies file bytes verbatim. Git's `core.autocrlf` setting can change line endings at checkout, before a push reads the file.

## Development Workflow

See [AGENTS.md](./AGENTS.md) for the orchestration model, model-routing policy, and review rules.
