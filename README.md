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
- `host MACHINE PORT` creates or shows a link. Use `host list` to see visits and URLs, and `host public`, `protect`, `rename`, or `rm` to change a link.
- `snapshot create MACHINE` saves a snapshot. Use `snapshot list`, `show`, `rename`, `share`, `unshare`, or `delete` to manage snapshots.
- `fork` creates machines from a machine or snapshot. `create NAME --from SNAPSHOT` creates one machine. `restore MACHINE [SNAPSHOT]` restores in place and requests an undo snapshot by default.
- Self-update & version: `update`, `version`

## Install and update on Windows

For a published release, run this in PowerShell:

```powershell
irm https://github.com/kyzer1023/bruny-windows-cli/releases/latest/download/install.ps1 | iex
bruny login
```

The installer verifies the public release's SHA-256 checksum and Authenticode signature, then adds `%LOCALAPPDATA%\Programs\bruny` to your user PATH. Set `BRUNY_INSTALL_DIR` before installing to choose another directory. Choose a path without a literal percent sign so Windows can store it in the expandable user PATH.

Run `bruny update --check` to see the available version or `bruny update` to install it. Development builds require `--force`. For a managed installation, use `scoop update bruny` or `winget upgrade Bruny.Bruny`.

To use another release source, set `BRUNY_DOWNLOAD_BASE` for the installer and `BRUNY_UPDATE_URL` for the CLI. Give each the full HTTPS directory URL containing the release files, such as an upstream server's `/cli/` directory. Redirects must stay on that origin. On `https://github.com`, the release paths `/<owner>/<repo>/releases/latest/download` and `/<owner>/<repo>/releases/download/<tag>` can also redirect to GitHub's release-asset hosts. Signed installations verify that the replacement has the same publisher.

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
