# Bruny Windows CLI — Technical Specification

Phases 1–7 are implemented. Phase 8 covers hardening and v1.0 readiness. Live findings tagged **[L]** in §2.4 come from the 2026-12-04 API investigation. The full live smoke, signed installation and manual Windows and VS Code checks remain release prerequisites. See the [release checklist](./PLAN.md#release-status). The compatibility target is upstream `bruny` **v0.6.3** (`/cli/VERSION`, released 2026-12-01).

This document specifies a native Windows implementation of the `bruny` command-line tool: the command surface, the REST and WebSocket APIs it depends on, the protocol details that the public docs do not cover, and the Windows-specific engineering design. [PLAN.md](./PLAN.md) holds the phased implementation and verification plan.

---

## 0. Sources and provenance

Each fact below carries a tag saying where it came from:

| Tag | Source | Confidence |
|---|---|---|
| **[D]** | https://docs.bruny.dev/ (single page: Quickstart, Machines, Terminal sessions, Pause/resume, Agents, API keys, Billing, Command line, OpenSSH, API) | Authoritative, public |
| **[W]** | https://docs.bruny.dev/websockets | Authoritative, public |
| **[I]** | https://bruny.dev/install, which redirects with a 302 to https://app.bruny.dev/cli/install.sh | Authoritative, public |
| **[S]** | https://app.bruny.dev/cli/SHA256SUMS, `/cli/VERSION`, and unauthenticated `GET /v1/regions\|plans\|images` | Authoritative, observed 2026-12-04 |
| **[B]** | Static string and symbol inspection of the public release binary `bruny-linux-amd64` v0.6.3 (SHA-256 `77b4ef18…bf4`) using `go version -m` and printable strings | Strong inference. Undocumented, so it may change without notice |
| **[L]** | Live observation 2026-12-04: unauthenticated route probing (404 "No such endpoint." vs 401 means the route exists), read-only same-origin GETs from the signed-in dashboard via the Playwright MCP Chrome extension, and static inspection of the public dashboard JS bundle (`/assets/index-*.js`) for routes, enums and the snapshot create payload | Authoritative for the dashboard/session path; API-key path assumed identical |
| **[P]** | Official Linux v0.6.3 CLI run against a loopback HTTP and WebSocket fixture | Observed client behavior |
| **[A]** | Our assumption or design choice | To be confirmed |

Docs URLs that return the SPA shell (`/llms.txt`, `/sitemap.xml`) contain nothing more. The docs consist of exactly two pages.

### 0.1 Upstream implementation facts [B]

- Language: **Go 1.26.11**, module `github.com/attabox/attabox-cli`. The repository is private: `github.com/attabox` exists, but the repo returns 404. Build flags: `CGO_ENABLED=0 -trimpath`, GOAMD64=v1. Size: 7.4 MB for linux/amd64, symbols not stripped.
- Dependencies (complete list): `github.com/coder/websocket v1.8.15`, `golang.org/x/crypto v0.59.0` (ssh key generation and parsing), `golang.org/x/sys v0.50.0`, `golang.org/x/term v0.48.0`. The CLI framework is the standard library `flag` package. There is no cobra.
- A single `main` package. Source files: `api.go commands.go config.go connect.go host.go login.go main.go snapshot.go sshconfig.go sync.go transfer.go tunnel.go update.go winch_unix.go`.
- **The only platform-specific file is `winch_unix.go` (SIGWINCH).** The upstream code base is therefore close to building for `GOOS=windows`. This shapes the strategy decision in PLAN.md §7.
- The product was formerly called **attabox**. The binary still honors the `ATTABOX_` environment prefix and an older config path, and its dev URL is `https://attabox-app.ngrok.dev`.

---

## 1. Command surface

Use `bruny <command> [arguments]` to run a command and `bruny <command> -h` for its options. With no arguments, `bruny` prints usage to stderr and exits 2. `help`, `-h`, and `--help` print help to stdout and exit 0. A machine is referenced by its **name, its ID, or a unique prefix of its ID** [D]. Snapshots accept the same reference forms [B]. An ambiguous prefix fails with `409 ambiguous_ref` [W].

Global environment [D][B]:

| Variable | Meaning |
|---|---|
| `BRUNY_API_KEY` | Use this key instead of the saved one (for CI) |
| `BRUNY_URL` | Dashboard/API origin, default `https://app.bruny.dev`. `login --url` [I] persists it |
| `BRUNY_CONFIG` | Path to the config file [P] |
| `NO_COLOR` | Disables ANSI styling [B] |
| `ATTABOX_*` | Legacy aliases [B]. Low priority on Windows |

### 1.1 Account

| Command | Synopsis | Behavior |
|---|---|---|
| `login` | `login [--api-key KEY] [--no-browser] [--url URL]` | Device-style sign-in. It calls `POST /v1/device/codes` [B], prints `Your sign-in code: NNNNNN`, and opens `{url}/device/auth…` in the browser [B]. The user types the code there, copies the API key the page shows, and pastes it into the terminal (`API key:` prompt, no echo). Pasting the 6-digit code instead of the key is detected: "that is the sign-in code, which goes in the browser page…" [B]. The key is validated (`GET /v1/me` [B]) and saved. `--no-browser` prints the link instead of opening it. `--api-key KEY`, or a key on **stdin** when stdin is not a terminal, only validates and saves the key. With organizations, `login` asks which account to use ("Personal" or an organization) [D][B]. On success it prints `Welcome to Bruny! You are signed in as …` and a "What's next" block [B]. |
| `logout` | `logout` | Deletes the saved key and prints "To stop the key working everywhere, revoke it at {url}/api-keys." [B] |
| `whoami` | `whoami [--json]` | Calls `GET /v1/me` and prints `<email> (<account>) on <url>`. `--json` prints the response as JSON |

### 1.2 Machines

| Command | Aliases | Synopsis | Notes |
|---|---|---|---|
| `list` | `ls` | `list [--json]` | `GET /v1/vms?limit=200`, newest first. Table columns `NAME STATUS SIZE REGION CREATED` [B] |
| `create` | | `create [NAME] [--size SIZE] [--region REGION] [--image IMAGE] [--starter PACKAGE] [--no-agent-logins] [--from SNAPSHOT] [--no-wait] [--json]` | `--size` accepts `tiny\|small\|medium\|large` or an exact plan ID. The default is `small`. With no region or image given, the first available one is used, and an invalid value lists the choices [D][B]. `--starter` accepts `default\|laravel\|typescript\|java\|motion\|marketing`. `--starter default` selects no starter [B]. `--from` uses the snapshot fork endpoint and inherits size, region, image, and contents. It accepts `--no-agent-logins`. Creating a fresh machine calls `POST /v1/vms` with an `Idempotency-Key` header, then waits on the operation by default. |
| `pause` | `stop` | `pause NAME [--no-wait]` | Sends `{"action":"stop"}` to `POST /v1/vms/{id}/actions`, then waits by default [P] |
| `resume` | `start` | `resume NAME [--no-wait]` | Sends `{"action":"start"}` to the same endpoint, then waits by default [P] |
| `delete` | `rm` | `delete NAME [--yes\|-y] [--no-wait]` | Without `--yes`, asks the user to type the machine name. A locked machine fails with `409 machine_locked` [D] |
| `set` | | `set NAME [--idle MINUTES\|never\|default] [--auto-wake on\|off\|default]` | With no flags, shows `auto-pause` and `auto-wake` and their source [B]. `--idle` accepts 10, 20, 30, 40, 50, 60, `never` or `default` [B]. Maps to `PATCH /v1/vms/{id}` with `idle_pause_minutes` (0 means never, `null` means the default) and `auto_wake` (`null` means the default) [D] |

### 1.3 Interactive and remote execution

| Command | Synopsis | Transport |
|---|---|---|
| `ssh` | `ssh NAME [--no-wake]` / `ssh NAME --stdio [--port 22]` | Interactive: the `shell` WebSocket, not OpenSSH. `--stdio`: the `tcp` WebSocket bridged to stdin/stdout, used as OpenSSH `ProxyCommand` [W][B] |
| `ssh-config` | `ssh-config [NAME…]` / `ssh-config --remove NAME` | See §5 |
| `attach` | `attach NAME [--no-wake]` | The `attach` WebSocket. `~.` at the start of a line detaches [D] |
| `exec` | `exec [--no-wake] NAME [--] COMMAND [ARGUMENTS…]` | The `exec` WebSocket. Exits with the remote status. A single COMMAND argument is run as shell code. Several arguments are POSIX-quoted and joined, as `ssh` does [B]. Stdin is forwarded **only when it is not a terminal** [B] |

`ssh`, `exec`, `push`, and `pull` resolve the machine first [D][B]. If it is paused and auto-wake is on, they call `POST /v1/vms/{id}/wake` and wait on the operation. `--no-wake` fails on a paused machine. `409 auto_wake_off` means auto-wake is disabled. Windows extends auto-wake and `--no-wake` to `attach` (G-11).

### 1.4 File sync

`push NAME PATH [TO] [--exclude PATTERN]… [--delete] [--dry-run|-n]` and `pull NAME PATH [TO] […same]`. Semantics are in §4.4 and the Windows design in §6.4.

### 1.5 Public links (`host`)

Documented [D]: `host NAME PORT`, `host list`, `host rm NAME PORT`. The v0.6.3 binary also has [B]:

```
bruny host MACHINE PORT [--json]              make a link (or show the one the port has)
bruny host list [MACHINE] [--json]            links and their visits (alias: ls)
bruny host public MACHINE PORT [--json]       no token needed
bruny host protect MACHINE PORT [--json]      token required again
bruny host rename MACHINE PORT NAME [--json]  3–40 chars [a-z0-9-], paid plans; old address stops working
bruny host rm MACHINE PORT                    address stops working; the next link for that port is new
```

With `--json`, `host public` and `host protect` print the updated link object. There is a limit of 10 links per machine. Link URLs look like `https://calm-otter-7k2q.bruny.link?_token=…` [D].

### 1.6 Snapshots, fork, restore (undocumented) [B]

These are present in v0.6.3 help text but absent from docs.bruny.dev:

```
bruny snapshot create MACHINE [--name NAME] [--description TEXT] [--share] [--pause]
bruny snapshot list [--org|--all] [--machine MACHINE] [--json]  (aliases: snapshot ls, snapshots)
bruny snapshot show SNAPSHOT [--json]
bruny snapshot rename SNAPSHOT NEW-NAME
bruny snapshot share SNAPSHOT [--yes|-y]
bruny snapshot unshare SNAPSHOT
bruny snapshot delete SNAPSHOT [--yes]              (alias: rm)
bruny fork MACHINE|SNAPSHOT [--name NAME] [--count N(1–10)] [--machine|--snapshot] [--no-agent-logins] [--no-wait] [--json]
bruny restore MACHINE [SNAPSHOT] [--no-undo] [--yes]
```

- `--pause` on `snapshot create` stops the machine while its memory is written. It is slower, but suited to a machine whose memory changes quickly.
- `--share` creates an organization-visible snapshot. The default is private. The CLI maps the flag to the request's `visibility` field (§2.2).
- Without `--yes` or `-y`, `snapshot share` prompts on a terminal and accepts `y` or `yes`. Declining exits 1 without a PATCH. With redirected stdin, the command exits 1 and prints `add --yes to confirm`.
- For snapshot references, Windows resolves a full ID first, then an exact name, then a unique ID prefix [A]. An ambiguous name or prefix fails with `409 ambiguous_ref`.
- The START column on snapshots is `instant` (the fork resumes memory in 1–2 s) or `boots`.
- `restore` first takes an undo snapshot of a running machine, kept 7 days, unless `--no-undo`.
- Fork names: `NAME-1`, `NAME-2`, … when `--count` is greater than 1.

### 1.7 Other

| Command | Synopsis | Notes |
|---|---|---|
| `update` | `update [--check] [--force]` [B] | §4.6 |
| `version` | `version` | Prints the version string, which `install.sh` captures |

---

## 2. REST API

Base: `{BRUNY_URL}/v1`, JSON, `Authorization: Bearer <key>` (keys look like `abx_…` [W]). `User-Agent: bruny-cli/<version>` [B]. Errors are `{"error":{"code","message"}}` with a matching HTTP status, and the message is meant for people [D].

### 2.1 Documented endpoints [D]

| Method & path | Body / query | Notes |
|---|---|---|
| `GET /regions`, `/plans`, `/images` | none | No auth. Observed shapes in §2.3 |
| `GET /vms` | `?limit=200` [B], `&cursor=` [B] | `{"items":[…], "next_cursor"?}` [B] |
| `POST /vms` | `{"region","plan","image","name"?}` | Returns immediately. The CLI adds `?wait=N` and `Idempotency-Key` [B] |
| `GET /vms/{id}` | | |
| `PATCH /vms/{id}` | `{"name"}`, `{"locked":bool}`, `{"idle_pause_minutes":0\|10..60\|null, "auto_wake":bool\|null}` | |
| `DELETE /vms/{id}` | | `409 machine_locked` |
| `POST /vms/{id}/actions` | `{"action":"stop"\|"start"\|"reboot"}` | The CLI sends `stop` for `pause` and `start` for `resume` [P] |
| `POST /vms/{id}/wake` | | `{"vm","operation"}`. `operation` is null if the machine is already running. `409 auto_wake_off` |
| `GET\|PATCH /settings` | `{"idle_pause_minutes","auto_wake"}` | Only the account owner can PATCH |
| `GET /vms/{id}/metrics` | | Last 15 minutes |
| `GET /operations/{id}` | `?wait=N` (at most 30) | Long-poll until the operation finishes |
| `GET /events` | `?vm={id}` | Activity log |

### 2.2 Undocumented endpoints used by v0.6.3 [B]

| Path | Inferred use |
|---|---|
| `POST /v1/device/codes` | Login: issues the 6-digit code (`code`, `expires_at`?) |
| `{url}/device/auth` (browser page) | Where the user enters the code |
| `GET /v1/me` | whoami, key validation. Fields include `account`, `account_id`, `email`, `user` |
| `GET /v1/links` (`?vm=`), `POST /v1/vms/{id}/links`, `PATCH\|DELETE /v1/links/{id}` [L] | `host` commands. List envelope is `{items, domain, can_rename, max_per_machine}` [L]. Fields: `url`, `port`, `name`, `visibility`/`public`, `visits`, `last_visit_at`, `vm_id`, `vm_name` |
| `GET /v1/snapshots?limit=200&scope=mine\|organization\|all[&vm=ID]`, `GET\|PATCH\|DELETE /v1/snapshots/{id}` | `snapshot list --machine` resolves the machine reference to the ID used by `vm` |
| `POST /v1/vms/{id}/snapshots` [L] | The CLI sends `{}` by default. `--name` and `--description` add their fields. `--share` adds `"visibility":"organization"` and `--pause` adds `"pause":true` [P]. |
| `POST /v1/vms/{id}/restore` | `snapshot_id`, undo flag. Response carries `undo_snapshot` |
| `POST /v1/vms/{id}/fork`, `POST /v1/snapshots/{id}/fork` [L] | `count`, `agent_logins` (default `true`), and optional `name`, with `Idempotency-Key` [P] |
| `GET {url}/cli/VERSION`, `/cli/SHA256SUMS`, `/cli/bruny-{os}-{arch}` | Self-update [S][B] |

JSON field names seen in the binary [B]: `account account_id api_key asked auto_wake available code created_at created_by created_by_email description desired_state disk_bytes disk_gb effective_auto_wake effective_idle_pause_minutes email error exit expires_at id idle_pause_minutes image instant items kind last_visit_at locked machines memory_mb message name next_cursor operation parent_snapshot_id pause_ms paused_reason plan port public ready_at region snapshot source_vm_id source_vm_name state_bytes status stored undo_snapshot url user vcpus visibility visits vm vm_id vm_name vm_status waiting`.

The upstream help establishes the `--share` and `--pause` flag names [B]. The binary also contains a `visibility` JSON field, whose use in the create request is established by the dashboard code [L] (§2.4).

Machine status words seen [B]: `running`, `stopped`/`paused`, `deleted`, `working`, and "starting" by implication. The live enums are in §2.4 (G-9 mostly resolved).

### 2.3 Observed catalogue (2026-12-04, no auth) [S]

- Regions: `kul1` "Kuala Lumpur 1" (available), `sgp1` "Singapore 1" (unavailable).
- Images: `debian-13-desktop` "Debian 13 desktop (XFCE)".
- Plans: `{id,name,vcpus,memory_mb,disk_gb,price_cents_hour,available,headless,trial}`. Available ones: `tiny-2g` (Tiny, 1 vCPU / 2 GB, headless), `default-4g` (**Small**, 2/4 GB), `medium-8g` (Medium, 4/8 GB), `large-16` (Large, 8/16 GB). `price_cents_hour` is `null` publicly.
- Size-class inference [A]: class equals `lower(plan.name)`, with `"Default"` treated as small. Choose the first plan with `available:true`, preferring non-headless. **Confirm this rule (G-3).**
- **Superseded by the live catalogue in §2.4**, which now lists 11 plans, most unavailable legacy ones.

### 2.4 Live verification, 2026-12-04 [L]

Method: see the [L] tag in §0. No API key was available or minted, so **nothing over the WebSocket API and nothing with `Authorization: Bearer` was exercised.** The dashboard uses a same-origin session cookie against the same `/v1` routes.

**Error handling at the edge.**
- An unknown path gives `404 {"error":{"code":"not_found","message":"No such endpoint."}}` *before* auth. A known path without credentials gives `401 {"error":{"code":"unauthenticated","message":"Sign in to continue."}}`.
- A known path with the wrong method gives **`405` with an empty body** (no JSON envelope). The client must tolerate non-JSON error bodies.
- `DELETE` may answer `204` (the dashboard's fetch helper special-cases it).
- Trial accounts: `POST /v1/vms` with a plan whose `trial` is false gives `402 trial_type` ("The Tiny type is not part of the Trial plan…").
- A disabled feature answers with a `*_off` code: `snapshots_off`, `databases_off`.

**Route table (existence verified by 401-vs-404 probing; shapes from session GETs).**

| Route | Status | Notes |
|---|---|---|
| `GET /me` | live | `{account:{id,name,kind:"personal"\|"organization",status,created_at,waiting}, accounts:[{id,name,kind,role}], user:{id,account_id,email,role,created_at,last_login_at}, avatar_url, has_password, welcomed}`. Display name: `"Personal"` when `kind=="personal"`, else `account.name` |
| `POST /me/account` | live | `{account_id}` switches the session account (dashboard only) |
| `GET /vms?limit=N[&cursor=]` | live | `{items:[VM], next_cursor:null\|string}`. `limit=1` honoured. Cursor paging was not exercisable (1 machine) |
| `GET\|PATCH\|DELETE /vms/{id}` | live | **Only a full UUID is accepted.** `GET /vms/{name}` and `/vms/{uuid-prefix}` return 404, so **name/prefix resolution is client-side** (list, then match) |
| `POST /vms` | live | Body `{region, plan, image, agent_logins: bool, starter?, name?}` plus `Idempotency-Key: <uuid>`. Response `{vm, operation}` |
| `POST /vms/{id}/actions`, `/wake`, `GET /vms/{id}/metrics` | live | The CLI uses actions `stop` and `start` [P]. Metrics fields are `{interval_seconds, window_seconds, now, samples:[]}`. |
| `POST /vms/{id}/snapshots`, `/fork`, `/restore`. `GET /snapshots?scope=mine\|organization\|all&limit=200[&vm=ID]`. `GET\|PATCH\|DELETE /snapshots/{id}` and `POST /snapshots/{id}/fork` | **live** (G-2, G-16) | See §2.2 for the CLI requests. The dashboard can add `everything=true` to the list query. Restore sends `{snapshot_id, undo: bool}`. Snapshot status values are `creating`, `ready`, and `failed`. The account must have snapshots enabled (`snapshots_off`). |
| `GET /links[?vm=]`, `POST /vms/{id}/links`, `PATCH\|DELETE /links/{id}` | live | Link name regex `^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$` |
| `GET\|PATCH /settings` | live | `{auto_wake, idle_pause_minutes, effective_idle_pause_minutes, enabled, can_edit, can_change_idle, idle_choices:[0,10,20,30,40,50,60]}` |
| `GET /operations/{id}[?wait=20]` | live | Unknown id gives 404 `not_found` |
| `GET /events[?vm=][&limit=]` | live | `{items:[{id,actor_type,actor_id,account_id,action,target_type,target_id,metadata,ip,created_at}], next_cursor}`. Actions look like `vm.stop.succeeded`, `session.login` |
| `POST /device/codes` | live, POST-only | `GET` gives 405. Response shape not observed (it would issue a real code) |
| `POST /device/auth` | live (browser page only) | `{code, account_id}` → `{secret, key:{name,…}}` |
| `/device/codes/{x}`, `/device/token`, `/orgs`, `/accounts` | **absent** (404) | No polling endpoint for device login |
| `GET /vms/{id}/exec\|shell\|attach\|tcp` | routed (401 without auth) | Not exercised (needs an API key) |

**VM object.** `{id, account_id, name, region, plan, image, desired_state, status, host_id, created_at, updated_at, deleted_at, starter, starter_status, locked, headless, idle_pause_minutes, auto_wake, effective_idle_pause_minutes, effective_auto_wake, last_active_at, paused_reason}`. Name regex: `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`.

**Snapshot create payload.** The dashboard sends a boolean `pause` and a `visibility` string set to `"organization"` when sharing is selected or `"private"` by default. It includes nonempty `name` and `description` values. The CLI sends only the fields set by flags (§2.2). The dashboard body comes from its request code. Authenticated snapshot creation was outside the live check. [Public dashboard bundle](https://app.bruny.dev/assets/index-nwYZJBZ6.js)

**Enumerations (G-9).**

| Field | Values | Display rule (dashboard) |
|---|---|---|
| `desired_state` | `running`, `stopped`, `deleted` | |
| `status` | `creating`, `running`, `stopped`, `error` (observed or compared in the bundle; others may exist) | `stopped` is shown as **paused**. A machine is *in transition* when `status != desired_state && status != "error"`, shown as `status → desired_state` |
| `paused_reason` | `user`, `idle`, `credit`, `deactivated` | Only meaningful when `status == desired_state == "stopped"` |
| `starter_status` | `null`, `installing`, `installed`, `failed` | |
| operation `status` | `queued`, `running`, then a terminal value (the success word was not observed; event names suggest `succeeded`/`failed`) | Wait loop: `GET /operations/{id}?wait=20` while status is `queued` or `running`, at least 1.5 s between polls, 10-minute cap |

**Plan catalogue and size classes (G-3).** `GET /plans` now returns 11 entries. Available ones (2026-12-04): `tiny-2g` (Tiny, 1 vCPU/2 GB, headless, `trial:false`), `default-4g` (Small, 2/4 GB, `trial:true`), `medium-8g` (Medium, 4/8 GB, `trial:true`), `large-16` (Large, 8/16 GB, `trial:true`). Unavailable legacy entries: `tiny-headless`, `tiny`, `tiny-headless-2g`, `default`, `default-6gb` (name "Default"), `medium`, `medium-12gb`. **`trial` means "allowed on the Trial billing plan".** Locked rule: `--size CLASS` picks the first plan in catalogue order with `available:true` and `lower(name) == CLASS`. `"default"` is treated as an alias of `small` only if no plan is named Small. An exact plan id is passed through. Default class `small` (`default-4g` today). The server enforces trial limits (`402 trial_type`), and the CLI surfaces that message as is.

**Device login (G-1, resolved).** `bruny login` → `POST /v1/device/codes` → show the 6-digit code and open `{url}/device/auth`. The browser page signs the user in if needed and shows an **account selector when the user has more than one account** (so the organization choice happens on the page, not in the CLI). The user types the code, the page calls `POST /v1/device/auth {code, account_id}` and displays `secret` ("Here is your API key… paste it into your terminal"). There is no polling endpoint, so pasting the key is the only path. The CLI validates with `GET /v1/me`.

---

## 3. WebSocket API [W]

`wss://{host}/v1/vms/{id}/{exec|shell|attach|tcp}`, with `Authorization: Bearer` on the upgrade request. Only API keys are accepted (`403 api_key_required` otherwise). The machine must be running (`409 not_running`), so wake it first. Pre-upgrade failures are ordinary API errors: `400 invalid_command|invalid_port`, `401 unauthenticated`, `403 api_key_required|port_not_allowed`, `404 not_found`, `409 ambiguous_ref|not_running|port_closed|host_updating`, `503 host_unreachable|machine_unreachable`.

Common rules:
- The server pings every 20 s. The client must keep reading so that pongs go out. With coder/websocket, pongs happen only while a `Read` is pending.
- Maximum message size is 1 MiB. Chunk input at 32 KiB or less [A].
- Close codes: `1000` (exec exited after `{"exit"}`, or tcp port closed), `4000` (session ended), `4001` (terminal unreachable, retry shortly), `4002` (machine moved hosts, reconnect), `4003` (machine paused; the reason text says whether reconnecting wakes it), `4004` (exec's first message was not a command). The close reason text is shown to the user.

### 3.1 exec
- Client to server: the first text message `{"command":"…"}`, within 15 s, at most 64 KiB. Binary frames carry stdin. Then `{"eof":true}`, which is **mandatory even with no input**.
- Fast path: up to 4,096 raw command bytes go in `X-Bruny-Command` using standard padded base64 (at most 5,464 encoded characters) [P]. When stdin is a terminal, add `X-Bruny-EOF: 1`. A reply with `X-Bruny-Command-Accepted: 1` skips the command frame. Longer commands go in the first text frame as `{"command":"…"}`.
- Server to client: binary frames where byte `0x01` is stdout and `0x02` is stderr, followed by the payload. Text `{"exit":N}` comes last (128+signal for a signal), then close 1000. **No `{"exit"}` before the close means failure.**
- Commands run in a login shell as user `user`, which has passwordless sudo.

### 3.2 shell
- Client to server: text `{"resize":[cols,rows]}` and binary keystrokes. The shell starts on the first message. **Send the resize first**, otherwise the shell starts at 80×24. Resend on every window change.
- Server to client: binary raw terminal output only. Ends with close 4000 when the shell exits.

### 3.3 attach
- Same as shell, plus `{"end":true}`, which kills the session. Everyone attached shares the latest size.
- On join, the server first sends `ESC ] 5379 ; bruny-session ; new BEL` or `ESC ] 5379 ; bruny-session ; resumed ; <unix-start> BEL`, then up to 256 KB of scrollback. The CLI consumes the marker across frame boundaries and prints the session banner to stderr. Resumed banners report relative time as `started … ago`. Detaching prints how to rejoin the running session.

### 3.4 tcp
- Raw tunnel to port 22 only (`?port=22` [B]; any other port gives `403 port_not_allowed`). Binary in both directions. Client `{"eof":true}` half-closes and the client keeps reading. Close 1000 when the remote end closes. No SSH authentication happens here. Keys go into `~/.ssh/authorized_keys` through exec, and host keys are read with `cat /etc/ssh/ssh_host_*_key.pub` [W][B].

---

## 4. Behavioral contracts (platform-neutral)

### 4.1 Configuration layout

| Item | Path | Content |
|---|---|---|
| Windows config | `%USERPROFILE%\.bruny\config.json` (PLAN.md Q-3) | `api_key`, `url`, and `account`. Logout removes the saved key and account and keeps the URL. |
| Official Linux config [P] | `$XDG_CONFIG_HOME/bruny/config.json`, or `~/.config/bruny/config.json` when unset | `url` and `api_key`. Mode `0600`. Logout deletes the file. |
| Official Linux legacy config [P] | `~/.config/attabox/config.json` | The official CLI reads the file in place. |
| SSH | `~/.bruny/ssh_config`, `~/.bruny/id_ed25519{,.pub}`, `~/.bruny/known_hosts` | §5 |
| Temp (remote) | `"$HOME"/.bruny-*`, `*.bruny-part` | Sync staging [B] |

`BRUNY_CONFIG` overrides the config file path on both clients [P].

### 4.2 Waiting and operations
`create`, `pause`, `resume`, `delete`, `fork`, and `restore` wait until done unless `--no-wait` [D]. Waiting long-polls `GET /operations/{id}?wait=20` in a loop, with a TTY spinner and elapsed seconds (`%s… %ds`) [B]. `create` uses `Idempotency-Key: <random>` so a retried POST cannot create two machines [B].

### 4.3 Escape sequence (`attach`)
`attach` detaches with WebSocket close 1000 when you type `~.` at the start of a line [P]. `ssh` forwards all keystrokes verbatim.

The attach scanner follows these rules.
- The state `atLineStart` begins true. It becomes true after a `\r` or `\n` has been sent, and false after any other byte is sent.
- When `atLineStart` is true and a `~` arrives, hold it. If the next byte is `.`, detach. If it is `~`, send a single `~`. Any other byte sends `~` plus that byte.
- It is a byte-stream scanner, so it works across chunk boundaries and pastes.

### 4.4 push / pull diff-sync protocol [B] (undocumented; implemented over the **exec** WebSocket with POSIX tools on the machine)

1. **Listing.** A remote script prints the magic header `BRUNY-SYNC\0`, then a type marker for the remote path: `D\0` for a directory, `F\0` for a file or symlink, or `N\0` for a missing path. For a directory it then runs `cd "$p" && find . -mindepth 1 \( -type f -o -type d -o -type l \) -printf '%y\t%s\t%T@\t%m\0%p\0%l\0'`, which emits type, size, mtime as fractional epoch seconds, octal mode, path, and symlink target, NUL-delimited. For a single file it uses `find "$p" -maxdepth 0 -printf …`.
2. **Plan** (`makePlan`). A file is sent when it is missing on the other side or its size or mtime differs. On Unix, a mode change alone also triggers a copy (§6.4). `--exclude` patterns apply on both sides. `--delete` removes destination-only entries. `--dry-run` prints the plan without acting.
3. **Push small files.** The CLI builds a local tar.gz (`packTar`) and streams it to `mkdir -p DIR && tar -xzpf - --no-same-owner -C DIR`.
4. **Push big files** (`pushBig`). The file goes in gzip-compressed chunks into `NAME.bruny-part` via `gzip -dc | dd of=PART bs=1M seek=OFF oflag=seek_bytes conv=notrunc status=none && [ "$(stat -c %s PART)" -eq EXPECTED ]`. Interrupted copies resume ("run it again and it carries on" [D]). Then `mv` into place.
5. **Pull small files** (`pullArchive`). Names go to the remote stdin, and `tar --null --no-recursion --hard-dereference -T - -czf -` streams back. The CLI unpacks locally (`unpackTar`), running `validRel` and `checkParents` against path traversal and symlink escape. A remote entry that was not requested aborts the copy: "the machine sent %q, which was not asked for; nothing more was copied".
6. **Pull big files** (`pullBig`). The CLI fetches ranges with `tail -c +OFF FILE | head -c LEN | gzip -1c` and resumes from local partial files.
7. **Delete.** Names go over NUL-delimited stdin to `xargs -0 rm -rf --`.
8. **Cleanup and robustness.** `dropTemp` removes the remote `"$HOME"/.bruny-*` staging files. `retryMoved` reconnects after close 4002.
9. **Path rules** [D]. A remote path is relative to `~` unless it starts with `/`, and `~/x` is the same as `x`. A trailing slash copies the directory's contents rather than the directory. Symlinks are copied as links. Modes and mtimes are preserved.

The Windows client uses 95 MiB (99,614,720 bytes) for both the big-file threshold and the chunk size. Files below the threshold also use chunked transfer when a resumable staging file exists. Push and pull stream each chunk without buffering it all in memory. The remote scripts depend on GNU find, tar, gzip, dd, and coreutils on the machine image.

Live progress uses stderr if it is a terminal, or stdout if only stdout is a terminal. The final summary always goes to stdout, with decimal sizes, elapsed time rounded to 100 ms, and singular or plural counts. Examples include `Pushed 1 file (67.1 MB) to vm:~/dst in 400ms.`, `Pulled 2 files (8.0 MB) to ./dir in 1.2s.`, and `<target> is up to date; 15 paths already matched.`

Dry-run output uses a six-character action column and one space before the path, as in `copy   path` and `delete path`. Directory paths end in `/`. A missing destination appears as `create path/` when copying a directory's contents. The CLI escapes terminal controls in plan paths and summary targets. The last line gives the counts as in `Would copy 2 files (8.0 MB) to ./dir and delete 1 path; 15 paths already match.`

### 4.5 Exit codes [A]
`exec` uses the remote status (0–255). A local or API error exits 1 with `bruny: <message>` on stderr. Usage errors, including invoking `bruny` with no arguments, exit 2. Explicit help exits 0. `attach` exits 0 on detach. Both `ssh` and `attach` exit 0 on close 4000 and 1 on close 4003 or another abnormal close (G-12). See §6.3 for `ssh --stdio`.

### 4.6 Self-update [B][I]
The CLI fetches `{signed-in origin}/cli/VERSION` and compares it semver-style (`releaseLess`), so dev builds (`isRelease` false) are skipped unless `--force`. It downloads `/cli/bruny-{os}-{arch}`, checks it against `/cli/SHA256SUMS` ("the download did not match its checksum; try again"), writes `.bruny-update-*` next to the binary, and renames over itself. It prints "Updated bruny X to Y at PATH." or "X is up to date". If the binary is not writable: "… cannot be replaced (…). Run it with the rights to write there, or install again: curl -fsSL {url}/cli/install.sh | sh". `--check` only reports.

---

## 5. ssh-config contract [D][B]

- It writes `~/.bruny/ssh_config` with one block per machine, containing `Host <name>`, `User user`, `ProxyCommand <bruny> ssh --stdio %n`, `IdentityFile ~/.bruny/id_ed25519`, `IdentitiesOnly yes`, `UserKnownHostsFile ~/.bruny/known_hosts`, and `ServerAliveInterval 30` [P]. Run `bruny ssh-config --remove MACHINE` to drop a machine.
- If `~/.ssh/config` lacks the Bruny Include, the CLI backs up the existing file to `~/.ssh/config.bruny-backup`. It adds `Include ~/.bruny/ssh_config` and a blank line at the top. See §6.3 for redirected Windows homes.
- It creates `~/.bruny/id_ed25519` (ed25519, OpenSSH format) if missing. For each running machine it appends the public key over exec (`mkdir -p ~/.ssh; f=~/.ssh/authorized_keys; if ! grep -qxF "$key" "$f"; then printf '%s\n' "$key" >> "$f"; fi`) and records the host keys in `~/.bruny/known_hosts`. A paused machine gets its key on its first `ssh`, which wakes it.
- With no NAME, every machine is updated and deleted machines are dropped. `--remove NAME` drops one machine. "No machines yet…" when the account has none.

---

## 6. Windows-native engineering design

Minimum OS [A]: Windows 10 1809 (build 17763) or Windows 11, on amd64 and arm64. That build is where VT input and output in conhost and ConPTY (used by the test harness) are reliable. Dev host: Windows 11 25H2 (26200).

### 6.1 Terminal I/O (`ssh`, `attach`)

The client does **not** need ConPTY. ConPTY is for programs that *host* a terminal. `bruny` is a terminal *client*: it puts the user's existing console into VT raw mode and relays bytes. ConPTY is used only in the automated tests (§PLAN 3.3).

**Entering raw mode** (package `internal/console`, using `golang.org/x/sys/windows`):
1. Get `hIn = GetStdHandle(STD_INPUT_HANDLE)` and `hOut = STD_OUTPUT_HANDLE`. Require `GetConsoleMode` to succeed on both. Otherwise see the non-console fallback below.
2. Save the original input mode, output mode, `GetConsoleCP()` and `GetConsoleOutputCP()`.
3. Input mode = `ENABLE_VIRTUAL_TERMINAL_INPUT | ENABLE_WINDOW_INPUT | ENABLE_EXTENDED_FLAGS`. This clears `ENABLE_PROCESSED_INPUT` (so Ctrl+C arrives as 0x03 and is forwarded), `ENABLE_LINE_INPUT`, `ENABLE_ECHO_INPUT`, `ENABLE_MOUSE_INPUT` and `ENABLE_QUICK_EDIT_MODE`. Turning quick-edit off stops a stray click from freezing output.
4. Output mode = original `| ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN | ENABLE_PROCESSED_OUTPUT`. If this fails (legacy console), exit with: "this console does not support VT sequences; use Windows Terminal or disable 'Use legacy console'".
5. `SetConsoleOutputCP(65001)` and `SetConsoleCP(65001)`.

**Input reader.** Use a `ReadConsoleInputW` loop, not `os.Stdin.Read`. Go's console `Read` goes through `ReadConsoleW` and has known quirks: Ctrl+Z (0x1A) is treated as EOF in some code paths, and UTF-16 surrogate pairs can be split. Verify the Ctrl+Z behavior in Phase 2 and keep the custom reader regardless. Processing rules:
- `KEY_EVENT` with `bKeyDown` set: emit `uChar` (UTF-16) `wRepeatCount` times. Combine high and low surrogates across records before converting to UTF-8. Ignore `uChar == 0` (bare modifiers). With VT input on, arrows, function keys and Alt combinations already arrive as VT sequences in `uChar`.
- Key-up of Alt that carries a character: emit it. This is the Alt+Numpad composition edge case.
- `WINDOW_BUFFER_SIZE_EVENT`: trigger a resize check. Ignore `FOCUS_EVENT` and `MENU_EVENT`.
- For `attach`, bytes from the reader pass through the escape scanner (§4.3). Both commands send keystrokes as binary WebSocket frames of at most 32 KiB.

**Resize.** The size is `srWindow.Right-Left+1` columns by `Bottom-Top+1` rows from `GetConsoleScreenBufferInfo`, which is the window and not the buffer. Recompute on every `WINDOW_BUFFER_SIZE_EVENT` and also poll every 250 ms, because conhost does not report window-only resizes. Send `{"resize":[c,r]}` only when the size changed. Send the initial resize **before** any keystroke, as the protocol requires.

**Output.** Write remote bytes with `windows.WriteFile(hOut, …)` directly. With output CP 65001 and VT processing, conhost and Windows Terminal parse UTF-8 and escape sequences across write boundaries. The OSC scanner consumes attach session markers before writing remote bytes. The CLI prints the banner to stderr with CRLF for a terminal and LF for redirected stderr.

**Restoration** (on every exit path). The `console.Session` type restores the saved modes and code pages. The restore is idempotent, guarded by `sync.Once`, and runs from:
- `defer` in `main` and in each command, plus `recover()` that restores and then re-panics. Goroutines spawned in sessions use a wrapper that recovers, restores and exits.
- Ctrl+C in raw mode: not a signal. 0x03 is forwarded to the remote side, as it should be.
- Ctrl+Break, `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT`, `CTRL_SHUTDOWN_EVENT`: Go's `os/signal` delivers these as `os.Interrupt` or `syscall.SIGTERM`. On close, Windows allows about 5 s, so restore the console, send a WS close (1000), and exit within 500 ms.
- `os.Exit` paths: the CLI routes everything through `exit(code)`, which restores first.
- Hard kill (`TerminateProcess`): cannot be handled. Document `reset` or reopening the tab as the recovery.

**Non-console stdin** (mintty or Git Bash pipes, redirected input). `GetConsoleMode` fails. For `attach` and `ssh`, if stdin is a pipe whose name matches the msys or cygwin pty pattern (`\\.\pipe\msys-*-pty*`), fail with guidance to use `winpty bruny …` or Windows Terminal. Otherwise run in "dumb" mode: forward bytes, send no resize except 80×24, and treat EOF as detach. **Phase 2 decision: support level for mintty (Q-7).**

### 6.2 exec, pipes and arguments on Windows

- **Is stdin a terminal?** It is a terminal when `GetFileType(stdin) == FILE_TYPE_CHAR` and `GetConsoleMode` succeeds. In that case send no stdin, only `{"eof":true}`, matching upstream. `NUL` is a char device but not a console, so it counts as piped (immediate EOF). Pipe and disk handles are forwarded.
- **Binary safety.** Read stdin and write stdout and stderr as raw bytes, with no CRLF translation in either direction. Stdout and stderr are demultiplexed by the 0x01/0x02 prefix and written with `WriteFile`. If stdout is a console, output passes through VT processing. Enable `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on stdout and stderr for exec as well, so remote colors render.
- **Documented shell caveats** (README):
  - `cmd`: `bruny exec box -- "cat > f" < f` is byte-exact.
  - PowerShell 5.1: native-to-native pipes and `Get-Content |` are **re-encoded text** (`$OutputEncoding`, CRLF added), and `<` is not supported. Use `cmd /c`, or PowerShell 7.4+ where native byte pipelines are preserved.
  - PowerShell capturing `bruny` output decodes with `[Console]::OutputEncoding`.
  - Optional Windows-only extension `exec --input FILE`, a deviation that needs approval (Q-8).
- **Argument quoting.** Go parses the Windows command line with `CommandLineToArgvW` rules. Joining several COMMAND arguments uses POSIX single-quote escaping (`'…'\''…'`), matching upstream `shellQuote`. Golden tests cover cmd, PowerShell 5.1 (legacy native argument passing breaks embedded `"`) and PowerShell 7.3+ (`$PSNativeCommandArgumentPassing = 'Standard'`). Document: prefer a single quoted argument.
- **Ctrl+C during a non-TTY exec.** The protocol has no signal message (G-6). Plan: on the first Ctrl+C, close the WS (1000) and exit 130; assume the server kills the remote process on disconnect, and verify that live.

### 6.3 Windows OpenSSH integration (`ssh-config`, `ssh --stdio`)

**Client discovery** (for diagnostics, `bruny ssh-config --check` [A], and messages): `%SystemRoot%\System32\OpenSSH\ssh.exe` is the inbox Win32-OpenSSH (9.5p2 on this host). Also check `where ssh`, Git for Windows `usr\bin\ssh.exe` (an MSYS build, OpenSSH 10.3 here), and VS Code's `remote.SSH.path`. If none is found, print `Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0`.

**Config locations** (verified 2026-12-04 against Win32-OpenSSH 9.5p2 and Git for Windows OpenSSH 10.3p1, with `ssh -G -F` and the T3b tests). By default both clients read `~/.ssh/config` from the user's **profile folder**. In a config file, both expand `~` (and resolve a relative `Include` against `~/.ssh`) through `$HOME` when it is set, else through the profile folder. Keep the upstream layout under `%USERPROFILE%\.bruny\`. When `~` means that home for both clients (the profile folder is `%USERPROFILE%`, and `$HOME` is unset or the same), bruny writes `Include ~/.bruny/ssh_config` and `~/.bruny/...` paths, which work unchanged for both clients, VS Code and Cursor. Otherwise (a redirected profile, a different `$HOME`, or the T3b tests) it writes absolute paths, which do not depend on `$HOME`. `IdentityFile` and `UserKnownHostsFile` use `C:/...`, which both clients read. The Include names the file twice, as `Include "C:/.../.bruny/ssh_config" "/c/.../.bruny/ssh_config"`. Win32-OpenSSH resolves `C:/...` and finds nothing at `/c/...`. Git for Windows ssh reads `C:/...` as relative to `~/.ssh` (no match) and resolves `/c/...`. A pattern that matches no file is skipped, so each client loads the file exactly once. For the same reason, `--check` and setup count an existing Include only when it reaches `~/.bruny/ssh_config` for both clients. A `C:/...`-only Include is not enough, so bruny adds its own line. With a redirected profile, plain `ssh NAME` reads the profile folder's config, so `ssh-config` and `--check` say to use `ssh -F "%USERPROFILE%\.ssh\config" NAME`. Win32-OpenSSH starts ProxyCommand with `CreateProcessW` (no shell, `%%` unescaped to `%`, no `%VAR%` expansion). Git for Windows runs it with `bash -c`, so `$` and backticks in the bruny path are refused.

**ProxyCommand quoting.** Win32-OpenSSH spawns the ProxyCommand with `CreateProcessW` (no shell), while MSYS ssh runs it through `/bin/sh -c`. One form works for both: the absolute path to `bruny.exe` with **forward slashes**, in double quotes, and no `exec ` prefix:

```
Host my-box
  User user
  ProxyCommand "C:/Users/Jane Doe/AppData/Local/Programs/bruny/bruny.exe" ssh --stdio %n
  IdentityFile ~/.bruny/id_ed25519
  IdentitiesOnly yes
  UserKnownHostsFile ~/.bruny/known_hosts
  ServerAliveInterval 30
```

- Resolve the path with `os.Executable()` and `filepath.EvalSymlinks`. If the path is a scoop shim or a WinGet links symlink, use the stable shim path so updates don't break the config ([A], verify per channel).
- Reject or escape `%` in the path (ssh expands `%` tokens) by doubling it to `%%`. Paths containing `"` are invalid on Windows anyway.
- Host aliases are machine names. Bruny names are lowercase `[a-z0-9-]`. Refuse names with whitespace or glob characters (`*?!`).

**Editing `~/.ssh/config` safely:**
1. Read the file as bytes and detect a UTF-8 BOM and the newline style (CRLF if any `\r\n` is present, else LF). Preserve both.
2. Scan for an existing `Include` line referencing `.bruny/ssh_config`, case-insensitively and allowing either slash direction. If found, do nothing (idempotent).
3. Otherwise, create `config.bruny-backup` if needed. Insert the Bruny Include and a blank line at the top, after the BOM if present. The Include must precede any `Host` or `Match` block. Reruns leave the resulting file byte-identical.
4. Write atomically: temp file in the same dir, `FlushFileBuffers`, `MoveFileExW(MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)`, then re-apply the original file's DACL to the new file.
5. Create `~/.ssh` if missing, with the ACL described below.

`~/.bruny/ssh_config` is wholly owned by bruny and regenerated each run. Use LF endings; Win32-OpenSSH accepts both. Write a header comment that it is generated.

**Permissions (critical).** Win32-OpenSSH refuses private keys and config files with permissive ACLs ("UNPROTECTED PRIVATE KEY FILE", "Bad owner or permissions"). For `id_ed25519`, `ssh_config`, `known_hosts` and `config.json`: set owner = current user, disable inheritance, and grant only the current user (FullControl), `SYSTEM` and `Administrators`. This is the same rule `ssh-keygen` applies. Use `SetNamedSecurityInfoW` with `PROTECTED_DACL_SECURITY_INFORMATION`. The test suite asserts that `ssh.exe -F` accepts the files.

**`ssh --stdio`.** Stdin and stdout carry tunnel bytes. On EOF the CLI sends `{"eof":true}` and keeps reading. On close 1000 it exits 0. A valid port other than 22 prints `bruny: Only port 22 can be tunnelled.` and exits 1 before sign-in or wake. An out-of-range port also exits 1. A nonnumeric port or a proxy failure exits 255. First use against a paused machine wakes it, installs the key, and records host keys before tunneling.

### 6.4 File sync (push/pull) on Windows

| Concern | Design |
|---|---|
| Separators | Internally every relative path is a slash path (`path`, not `filepath`). Convert at the boundary with `filepath.ToSlash` and `FromSlash`. Remote paths are never touched by `filepath` |
| Local roots | Accept drive-absolute paths (`C:\x`), relative paths, UNC (`\\srv\share\x`) and `\\?\` paths. A trailing `\` or `/` both mean "contents of". `C:` alone (drive-relative) resolves against the drive's cwd per Windows rules. Go adds `\\?\` for long absolute paths automatically. Also ship a `longPathAware` manifest (§6.6) |
| Invalid names on pull | Linux names can be illegal on Windows: `<>:"\|?*`, control characters 0x00–0x1F, trailing `.` or space, reserved device names (`CON PRN AUX NUL COM1–9 LPT1–9` and superscript variants, with any extension), and non-UTF-8 byte names. **Default: fail before writing anything** with the list of offending paths, and suggest `--exclude`. Q-9 asks whether to offer `--skip-invalid` |
| Case collisions | NTFS directories are case-insensitive by default. Detect two remote entries whose names fold to the same name within one directory, using simple Unicode case folding. Fail by default, using the same policy as invalid names. Skip the check when the target dir is case-sensitive (`GetFileInformationByHandleEx(FileCaseSensitiveInfo)`, WSL-style dirs). Plan comparisons look up local entries case-insensitively |
| Unicode | Windows names are UTF-16. An unpaired surrogate cannot be encoded in UTF-8, so warn and skip it on push. Normalization: no NFC/NFD conversion, bytes are compared as UTF-8 |
| Exec bit and modes, **push** | NTFS has no POSIX mode, and Go synthesizes 0666/0444. **Exclude mode from the change comparison on Windows** to avoid endless re-sends and clobbering remote `+x`. When a file already exists remotely, keep its remote mode: the tar entry gets the remote mode from the listing. New files get 0644, or 0755 when executable is inferred. Inference: the file is in a git work tree and the index mode is `100755` (one `git ls-files -s -z` per push, when `git` is available), else the content starts with `#!`. Directories get 0755. A read-only attribute maps to clearing `w` bits [A] |
| Modes, **pull** | Ignore the POSIX mode, except that a mode without the owner `w` bit sets `FILE_ATTRIBUTE_READONLY` ([A], Q-9). Mode is excluded from the comparison |
| mtime | Remote `%T@` has nanoseconds and NTFS stores 100 ns. Compare at **1 s granularity**, or 2 s on FAT/exFAT. Preserve fractional mtimes when writing where the filesystem supports them. |
| Symlinks, **push** | `os.Lstat` and `Readlink`. A relative target is converted `\`→`/` and sent as a symlink. An absolute Windows target (`C:\…`, `\\…`) is meaningless remotely: warn and skip. Junctions and mount points (Go reports `ModeIrregular` since 1.23) and other reparse points such as AppExecLinks are not followed and are skipped with a warning. OneDrive and cloud-file placeholders: warn that reading hydrates them |
| Symlinks, **pull** | Use `os.Symlink`. Go passes `SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE`, which works with Developer Mode or admin rights. Directory or file link type comes from the remote listing's type for the target (resolved within the tree when possible, else a file link). If creation fails with `ERROR_PRIVILEGE_NOT_HELD`, warn once and skip ([A], Q-9) |
| Hard links | Pull uses `--hard-dereference` (content copies). Push sends content only |
| Line endings | **Never converted.** Byte-exact. The README warns about git `core.autocrlf` |
| Excludes | Patterns use slash semantics on both sides. A pattern without `/` matches any path component's basename. A pattern with `/` matches relative to the transfer root. Excluding a directory excludes its subtree. Windows matching ignores case. |
| Atomic local writes | Write `name.bruny-part` in the target dir, apply mtime, then `MoveFileExW(REPLACE_EXISTING)`. On `ERROR_SHARING_VIOLATION` or `ERROR_ACCESS_DENIED` (AV scanners, editors), retry with backoff (5 times, about 2 s total), then report. Resumable big-file pulls keep `*.bruny-part` |
| Path-traversal safety | Validate every received name: no `..`, not absolute, no drive letter or `:` (blocks NTFS alternate data streams), no `\`, and the parent chain contains no symlinks (`checkParents`) |
| Remote side | Uses the POSIX tools in §4.4. Windows adds staging and path checks. |

### 6.5 Config and credential storage

| Option | Pros | Cons |
|---|---|---|
| **A. `%USERPROFILE%\.bruny\config.json`, restricted DACL** (selected in PLAN.md Q-3) | Uses the same directory as the Windows CLI's OpenSSH files. Works from any shell | Plaintext at rest, protected by the ACL |
| B. `%APPDATA%\bruny\config.json` | Windows convention, roams | Roaming profiles would sync the key |
| C. Credential Manager (`CredWriteW`, generic credential `bruny:{url}`) for the key, other settings in config.json | Encrypted at rest with the user's logon credentials | Not visible to WSL. Some enterprise policies block it. More code paths |
| D. DPAPI-encrypted blob in config.json | Encrypted at rest, file stays portable on the same machine | Config no longer readable by other tools. Needs a migration path |

The Windows CLI implements option A. `BRUNY_CONFIG` selects the file and `BRUNY_API_KEY` overrides its saved key. The other rows describe alternatives considered during design.

### 6.6 Packaging, distribution and self-update

**Artifacts** [A]: `bruny-windows-amd64.exe` and `bruny-windows-arm64.exe`, following the upstream `bruny-{os}-{arch}` scheme, plus `.zip` copies for winget and scoop. A `SHA256SUMS` file uses the upstream two-space format. An embedded manifest declares `longPathAware`, `activeCodePage=UTF-8`, `supportedOS` Win10, and `asInvoker`. Version info resources come from `go-winres` or `goversioninfo`.

**PowerShell installer** (`install.ps1`, used as `irm https://<host>/install.ps1 | iex`):
- It works on Windows PowerShell 5.1 and PowerShell 7. It forces TLS 1.2 on 5.1 with `[Net.ServicePointManager]::SecurityProtocol`.
- Architecture: `$env:PROCESSOR_ARCHITEW6432` or `PROCESSOR_ARCHITECTURE`, where `AMD64` maps to amd64 and `ARM64` to arm64.
- Install dir: `$env:BRUNY_INSTALL_DIR`, else `%LOCALAPPDATA%\Programs\bruny`. Per-user, no admin rights needed.
- It downloads to a temp file, verifies with `Get-FileHash -Algorithm SHA256` against `SHA256SUMS`, and moves into place. If an existing `bruny.exe` is running, it uses the rename-old swap described below.
- PATH: it reads `HKCU\Environment\Path` **raw** (`RegistryKey.GetValue(..., DoNotExpandEnvironmentNames)`) so `%VAR%` entries are preserved, and appends the dir if missing as `REG_EXPAND_SZ`. It broadcasts `WM_SETTINGCHANGE` ("Environment") via `SendMessageTimeout` and updates the current session's `$env:Path`. It never uses `setx`, which truncates at 1024 characters.
- It prints `bruny version` and the next step (`bruny login`). It warns if a WSL `bruny` exists, because the two have different homes.

**Package managers:**
- winget: a `portable` installer type manifest (zip with nested exe or bare exe) PR'd to `microsoft/winget-pkgs` per release, automatable with `wingetcreate` in CI. Its `Commands: bruny` creates the shim.
- scoop: our own bucket repo with `checkver` and `autoupdate` against GitHub Releases.
- Both are managed installs. `bruny update` detects them (the exe path under `\scoop\apps\` or `\WinGet\Packages\`, or the `WinGet\Links` shim) and prints `scoop update bruny` or `winget upgrade Bruny.Bruny` instead of replacing itself.

**In-place self-update of a running .exe.** Windows cannot overwrite or delete a running image but can **rename** it:
1. Resolve the executable path and stage the download in its directory. Hold the staging handle with `FILE_SHARE_READ` through SHA-256 verification, Authenticode publisher verification for signed updates, and publication.
2. Record the original executable's file ID, byte size, and SHA-256 from its open handle. Rename it to a unique backup in the same directory.
3. Rename the verified staging file by handle into the vacant executable path. All renames require a vacant destination. If publication fails, restore the backup when the path is free. If another file occupies the path, preserve both files and report the backup location.
4. After a successful installation, record ownership of any retained backup. On startup, open the recorded backup without following reparse points or sharing writes or deletion. Delete it through that handle only if the regular file matches the recorded ID, size, and SHA-256.
5. If the dir is not writable (e.g. Program Files), print the upstream-style message with the PowerShell installer one-liner.

Update source: see Q-4. Either our GitHub Releases, or `{BRUNY_URL}/cli/` if Bruny agrees to host Windows binaries. This choice affects `update` code and the installer.

**SmartScreen and code signing.** Binaries fetched by `irm`/`Invoke-WebRequest` and by winget or scoop carry no Mark-of-the-Web, so they do not trigger SmartScreen when run from a terminal. A browser-downloaded `.exe` does. Unsigned Go binaries are also a frequent false-positive target for Defender heuristics. Recommendation: Authenticode-sign every release with **Azure Trusted Signing**, which is cheap, CI-friendly and builds reputation quickly, with RFC 3161 timestamping. Until then, publish SHA256SUMS and submit binaries to the Microsoft Defender portal on false positives (Q-5).

---

## 7. Gaps, ambiguities and questions for the Bruny founder

| ID | Gap | Impact | How to resolve |
|---|---|---|---|
| G-1 | Login: shape of `POST /v1/device/codes` (request, response, expiry), exact browser URL (`/device/auth?code=`?), and how the organization choice is made (CLI prompt vs. page). Is there a polling endpoint, or is pasting the key the only path? | `login` UX | Founder, or a live run against the API with a key |
| G-2 | Undocumented REST endpoints: `/v1/me`, `/v1/links` (create, patch visibility and name, delete), `/v1/snapshots*`, `/vms/{id}/snapshot\|restore\|fork`, `POST /vms?wait=`, `Idempotency-Key`, pagination (`limit`, `cursor`, `next_cursor`). Are they public and stable? | host, snapshot, fork, restore, whoami | Founder (ask for docs or OpenAPI), then live verification |
| G-3 | Size-class → plan mapping for `--size small` and the default plan. The docs example `small-6g` is not in today's catalogue | create | Founder |
| G-4 | Sync: exclude-pattern grammar, mtime comparison precision, big-file threshold and chunk size, mode comparison rules, temp names. Is the remote-script contract stable across images? | push/pull correctness and compatibility | Founder, or a published sync spec |
| G-5 | `X-Bruny-Command` base64 variant, and the header size limit that should trigger the message fallback | exec latency | Founder or live test |
| G-6 | Does closing an exec WS kill the remote process (and with which signal)? Is there any way to send a signal or a TTY to exec? | Ctrl+C semantics | Founder and live test |
| G-7 | Reconnect policy: should `attach`, `shell` and `--stdio` auto-reconnect on 4001 and 4002 (upstream has `retryMoved` for sync only)? | Robustness | Founder |
| G-8 | Rate limits, `Retry-After`, the `503` retry budget | Client backoff | Founder |
| G-9 | Enumerations: VM `status` and `desired_state`, operation status values, `paused_reason` | Display, waiting | Founder or live |
| G-10 | Will Bruny host Windows binaries at `{origin}/cli/` (naming `bruny-windows-amd64.exe`?), so that `update` and `install.ps1` match upstream? | Distribution | Founder |
| G-11 | Does `attach` auto-wake? Docs list ssh, exec, push and pull only | UX | Founder or live |
| G-12 | `bruny ssh` exit status (shell WS has no exit frame) | Scripts | Founder |
| G-13 | Exact `~/.bruny/ssh_config` block (HostName, StrictHostKeyChecking, ServerAliveInterval, …) and the known_hosts host-pattern format | OpenSSH parity | Founder, or inspect a config generated by the Linux CLI on a test account |
| G-14 | `BRUNY_CONFIG`: file path or directory? `config.json` schema and versioning. Legacy path migration | Config parity | Founder |
| G-15 | Licensing and trademark: may a third party publish a binary named `bruny` and use the brand? Does the founder prefer to upstream Windows support into the private repo instead (§0.1: only `winch_unix.go` is platform-specific)? | Project strategy | Founder (highest priority) |
| G-16 | Snapshot, fork and restore are present in the binary but undocumented. Are they GA, beta, or plan-gated? | Scope | Founder |

### 7.1 Gap status after live and parity verification

| ID | Status | Resolution / what is still needed |
|---|---|---|
| G-1 | **Resolved** [L] | §2.4 "Device login". `POST /device/codes` response field names still assumed (`code`, `expires_at`) |
| G-2 | **Mostly resolved** [L] | All routes exist and shapes are recorded in §2.4. Stability is still a founder question. Cursor paging and Idempotency-Key replay were not exercisable |
| G-3 | **Resolved** [L] | Rule locked in §2.4. Trial accounts cannot use `tiny-2g` (`402 trial_type`) |
| G-4 | **Resolved** [P] | Basename globs match at any depth, a trailing `/` excludes the directory subtree, and `a/b.txt` is anchored. `**/x` matched `a/x` only in the test tree. Both clients compare mtimes at one-second granularity on the tested filesystem. Upstream writes whole seconds and recopies on a mode-only change. Windows preserves fractional mtimes and applies its Windows mode rules (§6.4). Upstream used tar at 98,566,144 bytes and chunks at 99,614,719 bytes. The exact cutoff is within that interval. Chunk size is 99,614,720 bytes. Upstream stages pushes as `.<file>.<8hex>.bruny-part`, writes with `dd seek=`, and sets mode and mtime before renaming. The tested pull and deletion commands use the tools in §4.4. |
| G-5 | **Resolved** [P] | `X-Bruny-Command` uses standard padded base64 through 4,096 raw bytes. Larger commands use the first text frame (§3.1). |
| G-6 | Open | Needs an API key and a running machine (WS) |
| G-7, G-8 | Open | No `Retry-After` was seen on any response. Founder |
| G-9 | **Mostly resolved** [L] | §2.4 enums. The operation success word is not yet observed |
| G-10 | Open | Founder |
| G-11 | **Resolved** [P] | Official `attach` exits 1 on a 409 from the attach endpoint without calling wake. Windows adds auto-wake and `attach --no-wake` (§1.3). |
| G-12 | **Resolved** [P] | For `ssh` and `attach`, close 4000 exits 0 and close 4003 or another abnormal close exits 1. Official `ssh` prints `Connection to <vm> closed.` on 4000 and `bruny: <vm>: <message>` on abnormal close. Windows `ssh` exits silently on 4000 and reports the pause reason on 4003. |
| G-13 | **Resolved** [P] | §5 lists the seven upstream Host directives and the Include separator. The upstream backup and `known_hosts` use mode `0600`. A host key line is `<name> ssh-ed25519 <key>`. Upstream writes the public key file with mode `0644`. |
| G-14 | **Resolved** [P] | `BRUNY_CONFIG` names a file. Linux defaults to `$XDG_CONFIG_HOME/bruny/config.json` or `~/.config/bruny/config.json` and can read `~/.config/attabox/config.json` in place. The Linux file contains `url` and `api_key` at mode `0600`. Linux logout deletes the file. Windows uses `%USERPROFILE%\.bruny\config.json` per PLAN.md Q-3. |
| G-15 | Open (highest priority) | Founder |
| G-16 | **Live** [L] | Routes are served and feature-gated per account by `snapshots_off`; GA status still a founder question |
