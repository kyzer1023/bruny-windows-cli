# Bruny Windows CLI — Implementation & Verification Plan

Phases 1–7 are implemented on `main` through `c9f4662`. Phase 8 covers hardening and verification for the first Windows release. The [technical specification](./SPEC.md) records the protocol and Windows behavior.

## 1. Policies (apply to every orchestrator and subagent)

1. **Model speed.** Use standard speed for Claude Code, Antigravity, and all non-OpenAI models. Pass `fastMode: false` explicitly on `claudeAgent`. Enable `priority`/`ultrafast` only on OpenAI models that advertise those tiers.
2. **Review.** `codex/gpt-6.2-astra` is the **first-opinion reviewer** for every code change and PR. `claudeAgent/claude-opus-5-5` (standard speed, `fastMode: false`) handles orchestration, prose/docs, and second-opinion review.
3. **Compute.** Build and test natively on the Windows host. Never run heavy Linux workloads in local WSL. Linux-side jobs (the real-Linux sync remote, `-race` stress loops on platform-neutral packages, cross-builds at scale) go to BoxCompute via `bxc`. Stop or delete each VM as soon as its run finishes.
4. **Clean room.** The upstream repo is private. Use only the public docs, observed wire behavior, and the string/symbol facts recorded in SPEC.md. Do not disassemble or decompile the upstream binary, and copy no upstream code.

## 2. Language & toolchain decision

**Recommendation: Go (1.26.x, `CGO_ENABLED=0`, `golang.org/x/sys/windows`, `golang.org/x/term`, `github.com/coder/websocket`, `golang.org/x/crypto/ssh`).**

Locally installed (2026-12-04):

| Tool | Version | Note |
|---|---|---|
| Go | **1.26.5 windows/386**, at `C:\Program Files (x86)\Go` (left untouched) | Phase 2 builds with a **user-local Go 1.26.11 windows/amd64** at `%USERPROFILE%\sdk\go1.26.11-amd64` (official zip, SHA-256 verified), run with `GOTOOLCHAIN=local`. `go.mod` pins `toolchain go1.26.11`. The `-race` detector on Windows also needs cgo and MinGW gcc (CI only) |
| Rust | rustc/cargo 1.88.0 (MSVC); 1.95.0 also installed | VS 2022 BuildTools present |
| Node | v24.18.1 | |
| Bun | 1.4.4 | |
| Python | 3.14.6 | |
| OpenSSH | Win32-OpenSSH 9.5p2 (inbox); Git-for-Windows OpenSSH 10.3p1 | Both are integration-test targets |
| PowerShell | 5.1.26100 (no `pwsh` found) | Install PowerShell 7 for installer tests |
| winget / scoop | v1.29.380 / present | |

| Criterion | **Go** | Rust | Bun/Node (`bun build --compile`) | Python (PyInstaller) |
|---|---|---|---|---|
| Upstream alignment | **Same language, same 4 deps; code could be upstreamed** | None | None | None |
| Windows console / ConPTY access | Good. `x/sys/windows` has SetConsoleMode, ReadConsoleInputW, CreatePseudoConsole | Excellent (`windows-sys`, crossterm) | Fair (libuv raw mode, limited CTRL_CLOSE control) | Fair (ctypes) |
| Single binary, cross-compile | **Trivial (amd64 and arm64 from any host, no cgo)** | Good (MSVC; arm64 needs target and linker) | ~60–100 MB runtime-embedded binary | Poor (bundles; heavy AV false positives) |
| Binary size | ~7–8 MB | ~3–5 MB | 60–100 MB | 15–30 MB |
| Self-update ergonomics | Simple (rename swap) | Simple | Large downloads | Awkward |
| Startup time | ~10 ms | ~5 ms | ~50–100 ms | 300 ms+ |
| Velocity for this team | **High.** The spec maps 1:1 onto upstream structure | Medium | High, but JS-only ecosystem for ssh/tar | Medium |
| Risk | Occasional Defender heuristics on unsigned Go binaries (mitigated by signing) | Slower iteration | Size, AV, console edge cases | Packaging, AV |

Rationale: Go matches upstream exactly (Go 1.26, coder/websocket, x/term, x/sys, x/crypto) and has first-class Win32 console and security APIs without cgo. It produces small static binaries for windows/amd64 and windows/arm64 from one command. Because the upstream code base is single-package with one Unix-only file, a Go implementation keeps the door open to merging Windows support upstream (Q-1).

## 3. Verification strategy

### 3.1 Test tiers

| Tier | What | Where | Gate |
|---|---|---|---|
| T0 Static | `go vet`, `staticcheck`, `govulncheck`, `gofmt`; PSScriptAnalyzer for `install.ps1` | Windows host and CI | Every PR |
| T1 Unit | Table and golden tests: flag parsing, API client (`httptest`), escape scanner, path validation, plan builder, ssh-config editor (LF/CRLF/BOM/existing Include/Host blocks/missing file), ACL setter, size-class picker, shellQuote with cmd/PS 5.1/PS 7 argv golden cases. `go test -fuzz` for path validation, escape scanner and tar unpack | Windows host natively; CI windows amd64 and arm64 | Every PR |
| T2 Fake server | `internal/fakebruny`: TLS `httptest` server implementing all REST endpoints (SPEC §2) plus the exec, shell, attach and tcp WebSockets (SPEC §3). It scripts edge cases: 20 s pings, the 1 MiB limit, close codes 4000–4004, exec without `{"exit"}`, `X-Bruny-Command-Accepted`, 409/503 errors, `?wait=` long polls, Idempotency-Key replay | Windows | Every PR |
| T3a ConPTY harness | `internal/testpty`: runs `bruny.exe` inside `CreatePseudoConsole`, writes keystrokes, reads the screen. Asserts: Ctrl+C forwarded as 0x03; no local echo; the initial resize precedes input; `ResizePseudoConsole` → `{"resize"}` seen by the fake server; `~.` detaches (exit 0 plus message); `~~` sends one `~`; surrogate pairs and emoji round-trip; OSC 5379 stripped. **Console restoration**: after bruny exits normally, panics (test hook), receives CTRL_BREAK, or gets ClosePseudoConsole, a helper `consolemode.exe` launched in the same pseudoconsole prints its modes and code pages, which must equal the originals | Windows | Every PR touching console, ssh or attach |
| T3b OpenSSH | The fake tcp endpoint bridges to an in-process `x/crypto/ssh` server. Generate config with `ssh-config` into a temp `USERPROFILE`, then run the **real** `C:\Windows\System32\OpenSSH\ssh.exe` and Git-for-Windows `ssh.exe` (`ssh my-box echo ok`, `scp`, `-L` forward). Install the test binary under a path with **spaces and non-ASCII characters**. Assert that ssh accepts the key and config ACLs | Windows (skip if ssh.exe is absent) | Every PR touching ssh |
| T3c Sync, POSIX emulation | The fake exec handler runs scripts with Git-for-Windows `bash.exe` (GNU find, tar, gzip, dd, stat) and a temp `HOME`. Covers protocol framing, plan, resume and delete, but not real Linux modes or symlinks | Windows | Every PR touching sync |
| T3d Sync, real Linux | The fake WebSocket server runs sync commands on a BoxCompute Linux VM over SSH. Covers modes, symlinks, invalid names, case collisions, and resume for files larger than 2 GiB. [Run the T3d SSH test](#run-the-t3d-ssh-test). | Windows and `bxc` | Sync phase exit, then nightly or pre-release |
| T4 Installer and update | Pester tests for `install.ps1` on PS 5.1 and PS 7 against a local release fixture: hash mismatch, PATH preservation with `%VAR%` entries (registry hive path injectable), arm64 detection. Self-update test: copy `bruny.exe` to temp, run it, have it `update` against a fake `/cli/`, assert the swap, `.old` cleanup on next run, and rollback on a failed move | Windows | Packaging phase, then every release |
| T5 Live smoke | `tools/smoke.ps1` against the real Bruny API (§5) | Windows host and a manual Windows 10 VM, with a live key | Phase exits and every release |

#### Run the T3d SSH test

On Windows, enable Developer Mode or run with permission to create symlinks. Use a case-insensitive Windows temp directory with at least 5 GiB free.

Configure a Windows OpenSSH host alias for a disposable BoxCompute Linux VM. The VM needs a POSIX login shell, GNU coreutils, findutils, tar, gzip, and `flock`. Pin the VM's host key in the alias's known hosts file and configure noninteractive authentication. The remote workspace needs at least 3 GiB free. It defaults to `/tmp`. If `/tmp` is too small, set `BRUNY_T3D_TMPDIR` to an existing, writable absolute POSIX directory such as `/workspace`.

```powershell
$env:BRUNY_T3D_SSH = 'bruny-t3d'
$env:BRUNY_T3D_SSH_CONFIG = 'C:\path\to\ssh_config'  # Optional. Otherwise use the default SSH config.
$env:BRUNY_T3D_TMPDIR = '/workspace'  # Optional. Otherwise use /tmp on the VM.
go test -count=1 -v ./internal/sync -run '^TestSyncT3dWindowsToLinuxSSH$'
```

The test uses strict host key checking and cleans up its remote `mktemp` directory. Delete the BoxCompute VM when the test finishes.

### 3.2 CI
GitHub Actions: `windows-2025` (amd64) and `windows-11-arm` (arm64) run T0–T4. An `ubuntu-latest` job cross-compiles `GOOS=linux,darwin` so the code stays portable for upstreaming and runs platform-neutral unit tests. `-race` runs on the Windows amd64 runner with MinGW. Long race stress loops go to BoxCompute. Releases are built with GoReleaser (zip and exe artifacts, SHA256SUMS, scoop and winget manifests, signing hook).

### 3.3 Review gates
Each phase ships as one or more PRs. Every PR follows this order:
1. Author orchestrator (Opus, `fastMode: false`) runs T0–T3 locally on Windows.
2. **First-opinion review: `codex/gpt-6.2-astra`** through a fresh `delegate_task` with the brief, the diff, the relevant SPEC sections and the test evidence. The author fixes findings, or rebuts them in writing.
3. Second-opinion review by Opus (`fastMode: false`) only for security- and robustness-critical surfaces: console restoration, ACLs and credentials, the self-updater, sync path validation, and the installer.
4. A phase exits when its exit criteria are met, CI is green on amd64 and arm64, and the review is clean.

## 4. Phases

### Release status

The CLI, native Windows integrations and release pipeline are implemented. Phase 8 has separate offline and live checks. The offline run uses a local fake API and a disposable profile. The following release checks still require external access or manual verification.

- Run §5 with a dedicated test key on Windows 10 and 11, including native arm64. Select a plan the account can create. Exercise snapshots on an account with the feature enabled.
- Check Windows Terminal, conhost and the VS Code terminal, including window-close recovery. Connect to the test machine with VS Code Remote-SSH.
- Configure Azure signing credentials and the GitHub release tag ruleset, then install and update a signed build on clean Windows hosts. See the [release configuration](./packaging/README.md).
- Record independent Astra review, native CI results and release sign-off before tagging v1.0.

Repository layout:

```
cmd/bruny/            main, version stamping (-ldflags -X)
internal/cli/         command table, flags (std flag pkg, upstream-compatible synopses), output/--json
internal/config/      ~/.bruny/config.json, BRUNY_* env, atomic write
internal/winsec/      DACL helpers (owner-only + SYSTEM + Administrators), file-replace helpers
internal/api/         REST client, errors, operations wait, idempotency, pagination, catalogue/size classes
internal/wsproto/     exec / shell / attach / tcp sessions over coder/websocket, close-code mapping
internal/console/     Windows raw mode, ReadConsoleInputW reader, resize, restore (+ _other.go stubs)
internal/escape/      ~. scanner
internal/sshcfg/      ~/.ssh/config Include editor, ~/.bruny/ssh_config writer, keys, known_hosts
internal/sync/        local scan, remote list parser, plan, tar pack/unpack, big-file chunks, scripts
internal/update/      release check, download+verify, rename-swap, managed-install detection
internal/fakebruny/   test server (T2)          internal/testpty/  ConPTY harness (T3a)
installer/install.ps1 packaging/{winget,scoop}  tools/smoke.ps1
```

| Phase | Scope | Deliverables | Exit criteria | Depends on |
|---|---|---|---|---|
| **P1 Spec** (done) | Research, SPEC.md, PLAN.md | This document set | User decisions on §6 | — |
| **P2 Foundation** | go.mod (`toolchain go1.26.11`), CI, `config`, `winsec`, `api`, `fakebruny` (REST). Commands: `version`, `login` (paste flow, `--api-key`, stdin key, `--no-browser`, browser open via `rundll32 url.dll,FileProtocolHandler` or `ShellExecuteW`), `logout`, `whoami`, `list/ls`, `create` (size classes, Idempotency-Key, wait), `pause/stop`, `resume/start`, `delete/rm`, `set`, `--json`, `NO_COLOR`, error formatting, exit codes | Working machine lifecycle | T0–T2 green; config file DACL verified; live: create, list, pause, resume, delete a `tiny-2g` | Decisions Q-1, Q-3, Q-6, Q-11 |
| **P3 WebSocket core and terminal** | `wsproto` (all four endpoints, pings, chunking, close codes); `exec` (header fast path, stdin detection, binary-safe demux, exit codes, Ctrl+C policy); `console` (VT raw mode, ReadConsoleInputW, resize, guaranteed restore); `escape`; `ssh` (shell); `attach` (OSC 5379 notes, `~.`, end); auto-wake for ssh, exec and attach | Interactive parity | T3a full matrix green on Windows Terminal and conhost; live: exec exit codes, cmd `<` piping, attach new/resumed/detach | P2 |
| **P4 OpenSSH** | `ssh --stdio` (half-close, wake, key install on first use); `ssh-config` (Include editor, generated config, ed25519 key, known_hosts, ACLs, `--remove`, prune); ProxyCommand path quoting; client discovery diagnostics | `ssh my-box`, scp, VS Code Remote-SSH | T3b green for both ssh clients and a spaced path; live: `ssh`, `scp`, `ssh -L`, manual VS Code Remote-SSH connect | P3 (wsproto) |
| **P5 File sync** | `push`/`pull`: remote listing, plan (Windows mode/mtime rules), tar pack/unpack, big-file resume, `--delete`, `--exclude`, `--dry-run`, invalid-name and case-collision policy, symlinks/junctions, atomic local writes, progress | Byte-exact, resumable sync | T1 fuzz, T3c, T3d green; live round-trip of the fixture tree; interrupted 1 GB push and pull resume | P3 (exec) |
| **P6 Links and snapshots** | `host` (create, list, rm, public, protect, rename), `snapshot *`, `fork`, `restore` | Full v0.6.3 parity | T2 green; live verification of each undocumented endpoint **after founder confirmation (G-2, G-16)** | P2; founder answers |
| **P7 Packaging and update** | Manifest and version resources, GoReleaser, `install.ps1`, `update` (rename-swap, managed-install detection, `--check`/`--force`), Authenticode signing, scoop bucket, winget manifest | Signed release pipeline | T4 green on PS 5.1 and 7; signed test release installed with `irm … \| iex` on a clean Windows 10 VM and Windows 11 arm64; `bruny update` swaps a running exe | P2; Q-4, Q-5, G-10 |
| **P8 Hardening and 1.0** | Full live smoke on Windows 10 1809+ and 11, amd64 and arm64; README/Windows guide (PowerShell piping caveats, mintty, autocrlf); telemetry-free crash safety review; docs review by Opus | v1.0.0 | All tiers green; zero open astra findings; the user signs off | P3–P7 |

## 5. Live smoke-test plan (`tools/smoke.ps1`)

Run from a Windows checkout with Go on PATH, Git for Windows, inbox OpenSSH, curl and permission to create symlinks. Supply a dedicated test account's key in `BRUNY_API_KEY`. The script creates a uniquely named `wincli-smoke-…` machine. Its `finally` block deletes identified resources and checks the result. Machine time and any optional snapshots may incur charges.

```powershell
.\tools\smoke.ps1 -BrunyExe .\bruny.exe
# On a Trial account that permits default-4g and has snapshots enabled
.\tools\smoke.ps1 -BrunyExe .\bruny.exe -Region kul1 -Plan default-4g -IncludeSnapshots
```

The default plan is `tiny-2g` in `kul1`. Use `-SkipSSH` or `-SkipConPTY` to omit that integration from a partial run. The automated Windows test supplies `-BaseUrl` with a loopback fake API, parses the scripts under both PowerShell versions and exercises cleanup after an injected failure.

1. `version`, `whoami`, `list --json` (schema sanity).
2. Create the named machine with the selected plan and region. Assert that it reaches the running state.
3. Check `uname -a`, exit code 7 and separate stderr. Compare the result of `cmd /c "bruny exec $name -- sha256sum < fixture.bin"` with the local hash. Exercise first-message fallback near the 64 KiB JSON message limit and verify rejection above that limit (SPEC §3.1).
4. `push`/`pull` round-trip of a fixture tree: spaces, Unicode, a nested 20-level path over 260 characters, an executable script with `#!`, a git-tracked `100755` file, a symlink, a 200 MB file interrupted mid-push and then resumed, `--exclude`, `--delete`, `--dry-run`. Pull back and compare hashes, mtimes (1 s), and remote modes (`stat -c %a`).
5. Pull invalid names (`CON`, `a:b`, `X`/`x`, created remotely with exec) → fails cleanly with nothing written.
6. `ssh-config`; `ssh $name true` with inbox ssh.exe and with Git ssh; `scp` both ways; `ssh -L` and a `curl` to a forwarded port.
7. `host $name 8000` (after `exec` starts `python3 -m http.server`); curl the link; `host list`; `host rm`.
8. `set $name --idle 10 --auto-wake on`; `pause`; `exec` auto-wakes; `pause`; `exec --no-wake` fails with the expected message.
9. ConPTY-driven `attach`: new session, type `echo hi`, `~.` detach, re-attach shows "Resumed" and the scrollback; `ssh` interactive with a resize.
10. P6 only: `snapshot create`/`list`/`fork --count 2`/`restore`/`delete`.
11. `delete --yes`; `list` no longer shows the machine.

Manual checklist (once per release): VS Code Remote-SSH connect; Windows Terminal and conhost and VS Code terminal rendering (vim, htop, colors); closing the window mid-attach leaves the console usable in a new tab and keeps the session running.

## 6. Decisions needed before Phase 2

Decisions for the **user**:

| ID | Decision | Recommendation |
|---|---|---|
| Q-1 | Strategy: an independent clean-room port, or an offer to contribute Windows support upstream? Upstream is Go with a single Unix-specific file, so the founder may prefer to ship `GOOS=windows` builds themselves | **Do both:** contact the founder now (G-15). Build P2–P3 as a clean, upstream-shaped Go module meanwhile, and decide after the founder replies |
| Q-2 | v1 scope: include the undocumented `snapshot`, `fork`, `restore` and `host public/protect/rename` from v0.6.3? | Yes, as P6, gated on founder confirmation |
| Q-3 | Credential storage default | `%USERPROFILE%\.bruny\config.json` with an owner-only DACL (upstream parity). Credential Manager as a later opt-in |
| Q-4 | Repo hosting, license, release and update source: our GitHub Releases, or `app.bruny.dev/cli/`? | Our GitHub Releases until Bruny agrees to host. Keep `update` pluggable |
| Q-5 | Code signing (Azure Trusted Signing, about $10/month, needs an identity-validated org or individual) and winget/scoop publication | Sign from the first public release. Ship scoop first, then winget |
| Q-6 | A live test account and API key, a spending cap, and permission for agents to create and delete machines | Required for P2's exit. Dedicated account, key stored as a local user env var only |
| Q-7 | Support matrix: minimum Windows build, arm64, terminals; mintty/Git Bash (non-console) support level | Windows 10 1809+ and 11, amd64 and arm64, Windows Terminal, conhost and VS Code. Mintty: exec, push and pull fully supported; ssh and attach print a `winpty` hint |
| Q-8 | Windows-only extensions (`exec --input FILE`, `ssh-config --check`, `push/pull --skip-invalid`) | Allow, behind clearly documented flags, and offer them upstream |
| Q-9 | Sync defaults: fail on invalid or colliding names; exec-bit inference (git index, then shebang); symlink fallback (skip and warn); map owner-read-only to the `READONLY` attribute | Accept as written in SPEC §6.4 |
| Q-10 | Binary name `bruny.exe` and install dir `%LOCALAPPDATA%\Programs\bruny`; how a future official Windows build would coexist | Same name (drop-in), per-user dir; `update` can later switch the source to official |
| Q-11 | Replace the local Go 1.26.5 **386** toolchain with Go 1.26.11 **amd64** (and install PowerShell 7 for tests) | Yes, before P2 |

Questions for the **Bruny founder** (details in SPEC §7): G-15 (licensing, name, and whether they would rather upstream Windows support), G-1 (device login), G-2 and G-16 (undocumented endpoints, stability), G-4 (sync contract), G-10 (hosting Windows binaries), G-3, G-5, G-6, G-7, G-9, G-11, G-12, G-13, G-14, G-8.

### 6.1 Pragmatic defaults locked for Phase 2 (2026-12-04)

These follow docs.bruny.dev, the live findings in SPEC §2.4, and the recommendations above. Each one can be revisited when the user or founder answers.

| ID | Locked default | Grounding |
|---|---|---|
| Q-1 | Clean-room, upstream-shaped Go module (`github.com/bruny-windows/bruny-cli`, internal packages). Founder contact stays open | Recommendation |
| Q-2 | `snapshot`/`fork`/`restore`/`host *` stay in P6. Routes are confirmed live [L], so P6 is no longer blocked on endpoint existence, only on the founder's stability answer | SPEC §2.4 |
| Q-3 | `%USERPROFILE%\.bruny\config.json`, protected DACL (owner + SYSTEM + Administrators). `BRUNY_CONFIG` names the file | Upstream parity |
| Q-4 | Update source deferred to P7; nothing in P2 depends on it | — |
| Q-5 | Deferred to P7 | — |
| Q-6 | **Still needs the user.** The signed-in account is on the **Trial** plan, and `tiny-2g` is rejected with `402 trial_type`, so the P2 live exit (tiny-2g lifecycle) cannot run as specified. Options: upgrade the account, or allow `default-4g` (Small) for smoke tests. No API key is in the environment. WS verification also needs a key | Live 402 |
| Q-7 | Windows 10 1809+/11, amd64 and arm64. P2 commands are plain console I/O and work in mintty too | — |
| Q-8 | No Windows-only extensions in P2 | — |
| Q-9 | Accept SPEC §6.4 as written (P5) | — |
| Q-10 | `bruny.exe`, per-user install dir (P7) | — |
| Q-11 | Done without touching the system install (see §2) | — |
| Login | Paste flow only (no polling endpoint exists). The org choice happens on the web page | SPEC §2.4 |
| Refs | Machine refs resolve **client-side**: exact name, then exact id, then unique id prefix, against `GET /vms?limit=200` (following `next_cursor`). Ambiguity → error listing the matches | `GET /vms/{name}` is 404 [L] |
| Status display | `stopped` → `paused`; transitional shown as `status → desired`; `paused_reason` appended for idle/credit/deactivated | Dashboard rules [L] |
| Waiting | `GET /operations/{id}?wait=20` while `queued`/`running`; any other status is terminal; `failed`/`error`/`cancelled` (or an `error` object) → exit 1 | [L] |
| Errors | Non-JSON bodies (e.g. 405) map to `HTTP <code>`. Exit codes: 0 ok, 1 error, 2 usage, 130 interrupted | SPEC §4.5 |
| Credential safety | The API key is only sent to `https://` origins (loopback `http` allowed) whatever the source (`--url`, `BRUNY_URL`, the saved config). Redirects that change origin or scheme are refused. The config file is written only on volumes that persist ACLs (FAT/exFAT is refused). A config file or folder that anyone other than the user, SYSTEM or Administrators owns or can change is refused on load and save | Astra review, 2026-12-04 |

