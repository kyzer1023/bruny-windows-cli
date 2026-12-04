# Bruny Windows CLI

Run Bruny cloud machines from Windows without WSL. The client targets Windows 10 version 1809 or later and Windows 11 on x64 (AMD64) and Arm64.

## Install

No Windows release is published yet, so build from source. The upstream Bruny CLI ships macOS and Linux binaries only. [Upstream release checksums](https://app.bruny.dev/cli/SHA256SUMS)

### Build from source

Install native Go 1.26.11 for your Windows architecture. From the root of this checkout, run the following in PowerShell. [Go downloads](https://go.dev/dl/)

```powershell
go version
go build -trimpath -o .\bruny.exe ./cmd/bruny
.\bruny.exe version
```

`go version` should report `windows/amd64` or `windows/arm64` for your architecture. Keep the executable in a stable location if you plan to use OpenSSH. Add that directory to your user PATH, or replace `bruny` with the executable's path in the examples.

### Install a published release

The commands in this section require the corresponding release or package to be published. Get the Windows assets from this project's [GitHub Releases](https://github.com/kyzer1023/bruny-windows-cli/releases) page when they are available.

- **PowerShell installer.** Review [the installer script](installer/install.ps1), then run the following in Windows PowerShell 5.1 or PowerShell 7. The script selects the architecture, verifies the executable's SHA-256 checksum and Authenticode signature, and adds the install directory to the current session and your user PATH. The default is `%LOCALAPPDATA%\Programs\bruny`. To use another directory, set `$env:BRUNY_INSTALL_DIR` before running the script. Choose a path free of percent signs and semicolons.

  ```powershell
  irm https://github.com/kyzer1023/bruny-windows-cli/releases/latest/download/install.ps1 | iex
  bruny version
  ```

- **Manual download.** Pick `bruny-windows-amd64.zip` or `bruny-windows-arm64.zip` for your system, or download the corresponding standalone `.exe`. Compare the download's `Get-FileHash -Algorithm SHA256` result with the entry for that exact filename in `SHA256SUMS` from the same release. Extract the ZIP or rename the standalone file to `bruny.exe`. Check that `Get-AuthenticodeSignature .\bruny.exe` reports `Valid` and inspect the signer. Move the executable to a stable folder and add that folder to your user PATH.
- **Scoop.** The repository contains a manifest template. Once a bucket carries the rendered manifest, add that bucket and run `scoop install bruny`.
- **WinGet.** The repository contains manifest templates for `Bruny.Bruny`. After publication in the WinGet source, run `winget install --id Bruny.Bruny --exact`.

### Update

For a script or manual install, run `bruny update --check` to check the available version and `bruny update` to install it. Once a release is available, use `bruny update --force` to replace a development build or reinstall the selected release. For a development build, use `bruny update --check --force` to check without replacing the executable. For managed installs, use `scoop update bruny` or `winget upgrade --id Bruny.Bruny --exact`.

Set `BRUNY_DOWNLOAD_BASE` for the installer or `BRUNY_UPDATE_URL` for the CLI to use a different release source. Give each the full HTTPS directory URL that contains the release assets. The updater also needs `VERSION`. Redirects stay on the same origin, with an exception for GitHub's release download URLs redirecting to GitHub release-asset hosts. When replacing an already signed executable, the installer and updater match the verified publisher of the replacement to the installed executable.

## Quickstart

Run `bruny login` in an interactive terminal and follow the browser instructions. With `bruny login --no-browser`, open the printed URL yourself. For noninteractive jobs, inject `BRUNY_API_KEY` through your secret store.

```powershell
bruny login
bruny whoami
bruny list
```

If you have a machine, use its name in place of `dev` below. To create one with the default Small plan, run `bruny create dev`. A new machine can incur usage charges.

```powershell
bruny exec dev -- uname -a
bruny ssh dev
```

Type `exit` to close the SSH shell. For a terminal session you can return to, run `bruny attach dev`. Attach prints session status on stderr. Type `~.` at the start of a line to detach, then run `bruny attach dev` again to resume.

## Command reference

Run `bruny --help` for the command list and `bruny COMMAND -h` for options. For subcommands, use `bruny host list -h` or `bruny snapshot create -h`.

| Task | Commands |
| --- | --- |
| Sign in and inspect the account | `login`, `logout`, `whoami [--json]`. The text format is `<email> (<account>) on <url>`. |
| Manage machines | `list` (`ls`), `create [NAME]`, `pause NAME` (`stop`), `resume NAME` (`start`), `set NAME`, `delete NAME` (`rm`) |
| Connect and run commands | `ssh NAME`, `ssh NAME --stdio [--port 22]`, `ssh-config [NAME...]`, `attach NAME [--no-wake]`, `exec [--no-wake] NAME [--] COMMAND [ARGUMENTS...]` |
| Sync files | `push NAME PATH [TO]`, `pull NAME PATH [TO]`. Both accept repeatable `--exclude`, `--dry-run` (`-n`), `--delete`, and `--no-wake`. |
| Manage port links | `host MACHINE PORT` creates or shows a link. Use `host list [MACHINE]` (`ls`), `host public MACHINE PORT [--json]`, `host protect MACHINE PORT [--json]`, `host rename`, or `host rm`. |
| Manage snapshots | `snapshot list [--machine MACHINE]` (`snapshot ls`, `snapshots`), `snapshot share SNAPSHOT [--yes\|-y]`, and `snapshot create`, `show`, `rename`, `unshare`, or `delete` (`rm`). |
| Copy or restore machines | `fork MACHINE`, `fork SNAPSHOT`, and `create NAME --from SNAPSHOT` accept `--no-agent-logins`. `restore MACHINE [SNAPSHOT]` requests an undo snapshot by default. |
| Inspect or update the CLI | `version`, `update [--check] [--force]`, `help [COMMAND]`. With no arguments, `bruny` prints usage to stderr and exits 2. |

See [Bruny documentation](https://docs.bruny.dev/) and the [Bruny WebSocket API](https://docs.bruny.dev/websockets) for service behavior and protocol details.

## Windows notes

### Run remote commands from Windows shells

With one argument after the machine name and optional `--`, `bruny exec` sends that argument as remote POSIX shell code. Put remote pipes, redirects, variable expansion, and compound commands in that one argument. With multiple arguments, `bruny` quotes them for the remote shell, preserving argument boundaries. Put local CLI flags such as `--no-wake` before the machine name.

```powershell
bruny exec dev 'echo $HOME | wc -c'
bruny exec --no-wake dev -- ls -la 'my dir'
```

```bat
bruny exec dev "echo $HOME | wc -c"
bruny exec --no-wake dev -- ls -la "my dir"
```

In PowerShell, single quotes keep `$HOME` and other shell syntax literal for the remote shell. Windows PowerShell 5.1's legacy native argument passing can strip embedded double quotes and drop empty arguments. In PowerShell 7.4 or later, use `$PSNativeCommandArgumentPassing = 'Standard'` if your session selects `Legacy`. The Windows default mode uses modern argument passing for `bruny.exe` and legacy rules for programs such as `cmd.exe`. In cmd, double quotes group an argument, and cmd still expands `%VAR%` references inside them. [PowerShell argument parsing](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_parsing?view=powershell-7.4)

#### Pipe bytes and redirect output

`bruny exec` forwards standard input from a pipe or file. It keeps remote stdout and stderr separate and returns the remote exit status when the server reports one. Read the process status with `$LASTEXITCODE` in PowerShell or `%ERRORLEVEL%` in cmd.

- **Windows PowerShell 5.1.** Pipes into and out of a native executable use text conversion. `Get-Content` reads text by default, `$OutputEncoding` controls the encoding used for native stdin, and `>` writes text as UTF-16LE by default. PowerShell reserves `<`. To pass binary files without text conversion, run the cmd command below, or invoke it from PowerShell with `cmd.exe /d /c 'bruny exec dev -- cat < fixture.bin > copy.bin'`.
- **PowerShell 7.4 or later.** Native-to-native stdout pipes and native stdout redirected with `>` preserve bytes. Use `Get-Content -AsByteStream -Raw` to send a file as bytes. Keep stderr separate. Merging it with `2>&1` or inserting a text cmdlet into the pipe uses text processing. [PowerShell pipelines](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_Pipelines?view=powershell-7.4) and [redirection](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_redirection?view=powershell-7.4)
- **cmd.** Use `<` and `>` for byte-preserving file redirection. Redirected output keeps the remote command's text encoding. Use `2> errors.txt` to save stderr separately.

PowerShell 7.4 or later:

```powershell
Get-Content -LiteralPath .\fixture.bin -AsByteStream -Raw | bruny exec dev -- cat > .\copy.bin
```

cmd:

```bat
bruny exec dev -- cat < fixture.bin > copy.bin
```

### Interactive terminals

Run `bruny ssh` and `bruny attach` in Windows Terminal, the Windows Console Host, or the VS Code integrated terminal with a Windows shell. Bruny uses the existing console for UTF-8 terminal I/O, resize events, and keystrokes. Ctrl+C in an interactive session goes to the remote terminal.

`ssh` forwards `~.` as keystrokes. On Windows, `attach` wakes a paused machine by default. Pass `--no-wake` to fail when the machine is paused.

For Git Bash in mintty, use `winpty bruny ssh dev` or `winpty bruny attach dev` if `winpty` is installed, or open a Windows console. Noninteractive commands such as `exec`, `push`, and `pull` can run without a Windows console. Ordinary redirected interactive input uses an 80x24 terminal and detaches at EOF.

Bruny restores console settings on normal exit and when it can handle a shutdown event. A forced kill such as `taskkill /F` skips process cleanup. If the console stops echoing or renders incorrectly, close the affected tab or window and open a new one.

### OpenSSH and VS Code Remote - SSH

`bruny ssh dev` opens a Bruny shell. For `ssh.exe`, `scp.exe`, port forwarding, or VS Code, generate an OpenSSH configuration using `bruny ssh-config`. The command installs a public key on the selected running machine, records its host keys, and adds an `Include` to `%USERPROFILE%\.ssh\config`. If the machine is paused, first use of the SSH alias wakes it and installs the key. Bruny keeps the generated configuration, private key, and known-hosts file under `%USERPROFILE%\.bruny`.

The generated Host blocks set `ServerAliveInterval 30`. A newly inserted `Include` is followed by a blank line. `ssh --stdio` exits 1 if the numeric port is other than 22. Nonnumeric ports and proxy failures exit 255.

```powershell
bruny ssh-config dev
bruny ssh-config --check
ssh dev
```

Both Windows OpenSSH and the OpenSSH client bundled with Git for Windows can use the generated configuration. Run `where.exe ssh` to see which client is on PATH. Run `bruny ssh-config --check` to inspect detected clients, the generated files, and their permissions. If Windows OpenSSH is missing, you can install the **OpenSSH Client** Windows optional feature. If `%USERPROFILE%` differs from the Windows profile folder, use the `ssh -F` path printed by `bruny ssh-config --check`.

In VS Code with the Remote - SSH extension installed, add one of these `remote.SSH.path` settings to the active profile's user settings. Adjust the paths for your installation.

| Client | Path in `settings.json` |
| --- | --- |
| Windows OpenSSH | `"remote.SSH.path": "C:/Windows/System32/OpenSSH/ssh.exe"` |
| Git for Windows OpenSSH | `"remote.SSH.path": "C:/Program Files/Git/usr/bin/ssh.exe"` |

Set `remote.SSH.configFile` to the user SSH configuration if you use a custom or redirected profile folder. In the Command Palette, choose **Remote-SSH: Connect to Host...** and select `dev`. If you move `bruny.exe`, rerun `bruny ssh-config dev` to refresh the proxy path. [VS Code Remote - SSH](https://code.visualstudio.com/docs/remote/ssh)

### Sync files with a Linux machine

`push` defaults to the machine's home directory. `pull` defaults to the current local directory. The optional destination is a directory. A trailing slash on a source directory copies its contents. Use forward slashes on the machine and quote paths containing spaces or `~/` in PowerShell.

```powershell
bruny push dev ./src/ '~/project' --exclude '*.tmp' --dry-run
bruny push dev ./src/ '~/project' --exclude '*.tmp'
bruny pull dev '~/project/' .\download --exclude cache
```

Use `--dry-run` to review the plan before using `--delete`. Delete removes destination-only entries within the copied tree. Excludes protect matching entries on both sides and match without regard to case on Windows. Large transfers reserve the `.bruny-part` suffix for staging. Rerun the same command to resume an interrupted transfer.

The default threshold for large files is 95 MiB. Large files transfer in chunks of up to 95 MiB. Live progress appears on stderr when it is a terminal, or on stdout when stdout is the only terminal. The final summary goes to stdout, for example `Pushed 1 file (67.1 MB) to dev:~/project in 400ms.` Dry runs print plan lines such as `copy   with space.txt` and `delete stale.txt`, followed by a summary. Directory paths end in `/`.

- **Line endings.** Sync copies bytes as stored on disk. Git's `core.autocrlf` can change bytes when it checks out files. For scripts that need LF on Linux, set `*.sh text eol=lf` in `.gitattributes` and verify the checkout before pushing. [Git attributes](https://git-scm.com/docs/gitattributes)
- **Names and case.** A pull fails during planning on names Windows cannot represent, such as `CON.txt`, `a:b`, and names ending in a dot or space. It also rejects collisions such as `Readme` and `README` in a case-insensitive destination directory. Rename the entries on the machine or exclude the conflicting paths and rerun.
- **Execute and read-only bits.** For a new pushed file, Bruny adds execute bits if Git records mode `100755` in its index or if the file begins with `#!`. Use `git update-index --chmod=+x -- path/to/script` to mark a tracked script. If a push replaces an existing remote regular file, it preserves that file's Linux mode. A pulled regular file without owner-write permission gets the Windows read-only attribute. Windows does not retain Linux execute bits on pull.
- **Links.** Bruny copies representable symbolic links as links. On push, it skips Windows absolute and drive-relative link targets, junctions, mount points, and unrecognized reparse points. On pull, enable Windows Developer Mode or use a shell with the privilege to create symlinks. When that privilege is unavailable, Bruny skips the affected links and warns.
- **Cloud placeholders.** A push can download OneDrive or other Cloud Files placeholder contents when it reads files. Bruny warns when it encounters these placeholders on push. Exclude the folder to avoid hydration. During a pull, Bruny skips and protects cloud placeholders it finds locally.

### Credentials, transport, and signing

Bruny stores a saved API key in `%USERPROFILE%\.bruny\config.json`. The file holds the key as JSON text and uses a protected Windows discretionary access control list (DACL) for the current user, SYSTEM, and Administrators. Bruny uses private permissions for its generated SSH key and checks ownership and permissions when it reads sensitive files. Use `BRUNY_CONFIG` to choose a separate config file. `BRUNY_API_KEY` and `BRUNY_URL` override the saved key and URL. `bruny logout` removes the saved key. An environment key stays active until you remove it from the environment.

The CLI uses HTTPS for the API and WSS for sessions. It refuses to send the API key over plain HTTP except to loopback for local tests. Release installers check SHA-256 and Authenticode. Signed release builds check downloaded updates before replacing the executable. The CLI sends no telemetry or crash reports.

## Develop and verify on Windows

Use Go 1.26.11 natively on Windows. Run `gofmt -l .`, `go vet ./...`, and `go test -count=1 ./...` from the repository root. Check verbose output for skips if your host lacks a test prerequisite. [CI workflow](.github/workflows/ci.yml)

| Tier | Coverage and prerequisites |
| --- | --- |
| T0 | Formatting and static checks. CI runs `gofmt` and `go vet` on both Windows architectures, with `staticcheck` and `govulncheck` on x64. |
| T1 | Unit and regression tests for commands, Windows paths and permissions, argument quoting, SSH config, and the sync plan. |
| T2 | Fake Bruny REST and WebSocket service tests. These run without a live account. |
| T3 | ConPTY terminal tests, OpenSSH tests with Windows OpenSSH and Git for Windows, and sync tests with Git for Windows Bash. The opt-in Windows-to-Linux sync test requires a Linux SSH target. [Run the Windows-to-Linux sync test](#run-the-windows-to-linux-sync-test) |
| T4 | Installer, update, and release-gate tests. Have both Windows PowerShell 5.1 and PowerShell 7 available so both installer cases and the PowerShell 7 release gates run. |
| T5 | Live smoke testing with a Bruny test account that can create a machine. The live checklist also covers Windows terminal hosts and VS Code Remote - SSH. [Run the live smoke test](#run-the-live-smoke-test) |

### Run the Windows-to-Linux sync test

Enable Windows Developer Mode or run with permission to create symlinks. Use a case-insensitive Windows temp directory with at least 5 GiB free.

Configure an OpenSSH host alias for a disposable Linux VM. The VM needs a POSIX login shell, GNU coreutils, findutils, tar, gzip, and `flock`. Pin the VM's host key in the known hosts file and configure noninteractive authentication. The remote temp directory needs at least 3 GiB free. It defaults to `/tmp`. If needed, override it with an existing, writable absolute POSIX directory.

```powershell
$env:BRUNY_T3D_SSH = 'bruny-t3d'
$env:BRUNY_T3D_SSH_CONFIG = 'C:\path\to\ssh_config'  # Optional. Uses the default OpenSSH config if unset.
$env:BRUNY_T3D_TMPDIR = '/workspace'  # Optional. Defaults to /tmp.
go test -count=1 -v ./internal/sync -run '^TestSyncT3dWindowsToLinuxSSH$'
```

The test uses strict host key checking and removes the remote directory it creates.

### Run the live smoke test

Build `bruny.exe` and put your test account key in `BRUNY_API_KEY`. Run from Windows with Go on PATH, Git for Windows, Windows OpenSSH, curl, and permission to create symlinks. [Smoke script](tools/smoke.ps1)

```powershell
.\tools\smoke.ps1 -BrunyExe .\bruny.exe
```

The script creates and cleans up a disposable machine. It checks account and machine commands, exec and binary pipes, sync and interrupted transfer recovery, OpenSSH, public links, pause and auto-wake, and ConPTY terminal sessions. It defaults to `tiny-2g` in `kul1`. Use `-Plan` and `-Region` to select a plan and region your account can use. Use `-IncludeSnapshots` on an account with snapshot access to test snapshots, forks, and restore. Use `-SkipSSH` or `-SkipConPTY` for a partial run. Machine time and snapshots may incur charges.

For each release, connect with VS Code Remote - SSH, check rendering in Windows Terminal, conhost, and the VS Code terminal, and close the window mid-attach to verify the session can be resumed in a new tab.

### Status

Before v1.0, run the live smoke test on Windows 10 and 11 on x64 and Arm64, and complete the manual terminal and VS Code checks. Configure Azure Artifact Signing and the GitHub tag ruleset, then verify signed installs and self-updates on clean Windows hosts.

### Release prerequisites

The release workflow requires passing native x64 and Arm64 CI on the tag's commit and a GitHub tag ruleset that prevents changes to release tags. Configure Azure Artifact Signing with a certificate profile, an application that has the **Artifact Signing Certificate Profile Signer** role, and all six signing secrets documented in the release instructions. GoReleaser signs and timestamps both executables before creating archives and checksums. The publish step verifies the staged executable signatures again. The workflow renders package manifests for separate submission to Scoop and WinGet. [Release and signing instructions](packaging/README.md)
