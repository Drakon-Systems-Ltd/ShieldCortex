# Updating and operations

Operator detail that used to sit on the README: how to update, what 5.3, 5.4 and 5.5 changed, the policy lock, recall prerequisites, and the host-wiring notes. The [changelog](https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/CHANGELOG.md) is the release record. Coming from 4.x, read [Upgrading to 5](UPGRADING-5.md) before you install.

ShieldCortex does not replace OpenClaw, Hermes, or Claude memory. Native memory stays the brain. This package is the door.

<a id="node-requirement"></a>

## Node requirement

ShieldCortex 5.x requires Node 22.14+ or Node 24+: Node 22.14 or later within 22.x, or Node 24 or later. Node 20 is no longer supported, and neither is Node 23. npm normally warns on unsupported versions (`EBADENGINE`) and installs anyway; with engine-strict enabled it refuses. On an unsupported Node the database engine fails to load and `shieldcortex doctor` fails. Coming from 4.x, read [Upgrading to 5](UPGRADING-5.md) before you update. Action Guard stays off by default; enable it deliberately.

<a id="updating"></a>

## Updating

Coming from 4.x: back up `~/.shieldcortex` and read [Upgrading to 5](UPGRADING-5.md) first. Within 5.x:

```bash
shieldcortex update
shieldcortex doctor
```

`update` upgrades the package and refreshes the integrations already installed on this box: OpenClaw plugin, skill and hook, Hermes plugin copy, Claude Code hooks, state permissions. It **may restart the OpenClaw gateway**, and on macOS a ShieldCortex dashboard service still serving the old build; running it in a terminal counts as consent, with no further prompt. It asks before wiring hosts that are present but not yet wired; headless runs only list them. Read the final summary even when the command exits 0.

Warnings and re-run commands do not by themselves set the exit code. An npm failure, a failed OpenClaw protection check, or a plugin, hook or Hermes refresh marked unfinished exits 1. Other warnings can exit 0, so read the summary and run `shieldcortex doctor`.

- **An approval is for the exact command text.** An approval that was waiting or not used yet before the update may not count after it: let the agent try again, and approve that request if it asks. A retry approved with `approve --denial` or on a card is for that exact call, its `timeout` included. No configuration or schema change.

### Restart controls

- `SHIELDCORTEX_SKIP_GATEWAY_RESTART=1` — ShieldCortex never restarts the OpenClaw gateway: not from `update`, not from `shieldcortex openclaw install`, not from npm's postinstall, in a terminal or not. It is checked before any consent. Restart by hand when ready.
- `SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1` and `SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1` — a headless `update` (cron, CI, an agent) needs both to apply the OpenClaw protection fix-up and reload the gateway afterwards. Without the first it only reports what it would change; without the second it applies the fix-up but skips the reload.
- `SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1` alone — enough for a headless `shieldcortex openclaw install` to restart the gateway, including the one npm's postinstall runs to refresh an existing OpenClaw integration; that path does not read the reconcile variable.
- `SHIELDCORTEX_SKIP_AUTO_OPENCLAW=1` — set on `npm install -g shieldcortex` to keep postinstall away from `~/.openclaw` entirely: no refresh, no installer, no restart.

### Dashboard update check

The local dashboard asks the npm registry for the latest version (`npm view shieldcortex version`, cached 5 minutes). To turn that lookup off:

```bash
shieldcortex config --dashboard-update-check false   # writes "dashboardUpdateCheck": false
```

or set `SHIELDCORTEX_SKIP_UPDATE_CHECK=1` for the dashboard/API process. The dashboard then reports the check as off instead of looking up a newer release; installed and running versions are still shown. This turns off that one lookup only. It is not an offline mode: `shieldcortex update`, the dashboard's Update button, cloud sync and other features that use the network behave as before.

### Dashboard host names

From 5.32.2, the local dashboard page (port 3030) and its API (port 3001) answer by default under `localhost`, `127.0.0.1` and `[::1]`. These are names in a request, not addresses to listen on: the page listens on 127.0.0.1. Any other name gets a 403 answer that names the setting below. To add names, set them where the dashboard is started, then restart it. `shieldcortex dashboard` uses an API that is already running, so restart that one too:

```bash
SHIELDCORTEX_ALLOWED_HOSTS=dash.example,my-box shieldcortex dashboard
```

Use exact names, separated by commas, without a scheme, port, path or wildcard. A name does not include its subdomains. If one entry is not a plain host name, the whole list is ignored and the start log says so.

- **SSH tunnel to localhost:** nothing to do.
- **What to add:** only names that requests really arrive with at the page, or at an API on a loopback address. A name you type can be changed by a proxy on the way. The list decides which names are answered. It does not make the page or the API reachable from another machine or a container.
- **Proxy:** a proxy that passes on the name you typed needs that name in the list. A proxy that sends `localhost` or `127.0.0.1` needs nothing.
- **Container:** if your set-up forwards a container's requests to a loopback address on the host, and they arrive with a name such as `host.docker.internal`, add that name.
- **`CORTEX_CORS_ORIGINS`** is a different setting: it lists the page addresses, with scheme and port, from which a browser may call the API. Set it only if the API receives a browser origin that it doesn't already allow. The setting replaces the built-in origins, so include every one you still use, for example `http://localhost:3030`.
- **API that listens on a network address** (set with `SHIELDCORTEX_HOST` and `SHIELDCORTEX_ALLOW_NON_LOOPBACK=1`): answers as before.
- **Background service:** it does not see the settings of your shell. On Linux, run `systemctl --user edit shieldcortex-dashboard.service`, add `[Service]` and `Environment=SHIELDCORTEX_ALLOWED_HOSTS=dash.example`, and restart the service. On macOS, add it to `EnvironmentVariables` in `~/Library/LaunchAgents/com.shieldcortex.dashboard.plist` then unload the file and load it again; `service install` and `service repair` write that file new, so add it again afterwards.
- **`npm run start` in `dashboard/`** (source checkout): run `npm run build` in the project folder first.

### Updating by hand

1. **Package** — `npm install -g shieldcortex@latest`. On a box with an earlier OpenClaw hook or plugin, npm's postinstall refreshes it and can restart the gateway (see Restart controls). How it decides what to refresh: [install-time refresh](openclaw-integration.md#install-time-refresh-postinstall).
2. **Claude Code** — `shieldcortex setup claude` (or the older `shieldcortex install`, the same install) re-runs the hook setup in `~/.claude/settings.json`: missing hooks added, old `npx` entries migrated, timeouts fixed. Existing Stop / SessionEnd opt-ins are left as they are.
3. **OpenClaw** — `openclaw plugins install --force npm:@drakon-systems/shieldcortex-realtime@latest`, then `openclaw gateway restart` if the hook was refreshed too. `shieldcortex openclaw install` does plugin, hook and restart in one go (`--no-gateway-restart` to skip the restart). Pinned versions, forced reinstall and the update lock: [updating the plugin](openclaw-integration.md#updating-the-plugin).
4. **Hermes** — `shieldcortex hermes install` copies the plugin into `~/.hermes/plugins/shieldcortex`; it gates tool calls once `hermes plugins enable shieldcortex` has run and the local API (`shieldcortex api`) is up. Restart the Hermes gateway after a refresh. `shieldcortex hermes status` reports presence, not enforcement.
5. **Background service** — if you ran `shieldcortex service install`, check `shieldcortex service status`. On `Healthy: no (repair recommended)`, run `shieldcortex service repair` with the mode flag you installed with (`--api`, `--headless` or `--dashboard`). Linux and macOS restart the service; Windows schedules it for the next login.
6. **Doctor** — `shieldcortex doctor` warns when the OpenClaw plugin or Hermes copy is behind the package and names the command to run. It exits 1 on a failure (`--strict` also fails on warnings). Repairs are opt-in flags: `--fix-project-keys`, `--fix-action-guard`, `--fix-hermes-plugin-copies`.

<a id="whats-new-in-519"></a>

## What's new in 5.19

- **Action Guard: audit-only native-exec provenance signal (#1025, PR #1026).** With Action Guard on, the Claude Code hook and the OpenClaw plugin record, per session, the paths the agent wrote (write-family tools, shell redirections, `tee`, `dd of=`, `curl -o`, `wget -O`) or compiled (`cc`, `gcc`, `g++`, `clang`, `tcc`, `nvcc`, `ghc`, `rustc`, `gfortran`, `ld` with `-o`, the default `a.out` except for `rustc` and `ghc`, and `go build -o`). When a later call runs, preloads (`LD_PRELOAD`, `LD_AUDIT`, `DYLD_INSERT_LIBRARIES`) or names one of those files, and the file now has an ELF, Mach-O or PE header that the recorded call changed, the audit row gets an optional `nativeExec` field made of enums only: `action` (`exec`, `load` or `reference`), `provenance` (`agent-written`, `compiled-output` or `ambiguous`) and `sameCall` for a compile and run in one call. `sameCall` is prospective: it is named from the compile command without reading the output's header, so it does not prove the compile or the run happened. The field is added after the decision is final, and no decision, severity, taint-escalation, approval or posture code reads it, so what the guard allows, holds or blocks is unchanged, in clean and tainted sessions alike. A benign allow that carries the field gets one audit row of its own (the Claude Code hook with the usual redacted args; the OpenClaw plugin with a tool-name-only preview and no args); `auditAllows: false` turns that row off. Records are create-once files under `~/.shieldcortex/native-provenance/<session key>/`, each named by an HMAC of the path keyed by the session and holding only a kind, the file's pre-call stat and a timestamp, so the store holds no path text. Sessions idle for over 24 hours are swept when a later session first records, not on a timer; the sweep removes only expired session directories this user owns, and the store refuses a root or session directory that is a symlink, is not a directory, or is owned by another user. Probe, recording and sweep share one 250 ms budget per call, after which nothing more is labelled, recorded or swept. Best effort: not covered are paths built at runtime, bare names found on PATH, a computed `cd`, writes it does not recognise (`cp`, `mv`, archive extraction, writes inside a script), loads whose path is not a literal in the call, executable-memory mapping, and calls with no session id. Any file starting `MZ` reads as PE and a Java class file shares the Mach-O universal magic, which affects the log label only. This replaces the closed deny/hold design in #1019. No configuration change. Action Guard stays off by default.

<a id="whats-new-in-518"></a>

## What's new in 5.18

- **Action Guard webhook notifications carry a readable card (#815 A, PR #996).** When the Claude Code hook sends a headless denial (`action_guard_denial` with outcome `denied_no_prompt_surface`) or a held approval request (`approval_requested`) to the `actionGuard.notify` webhook, the body now ends with a `card` object: a plain-English what, why and who, the exact command that allows it (`shieldcortex approve --denial <actionId>` for a denial; `shieldcortex approve <hash> --attempt <id>` and `shieldcortex deny …` for a held call), a ready-to-send `text` rendering, and, for a denial, Approve and Deny choices that carry only the action id. The card is `version: 1` and has no one-tap path: a receiver should show the command, not a button. The what line is one of a fixed set of sentences chosen by the kind of action and never names the target (no branch, path, host, URL, argument or file name); every line passes the credential redactor and is length-bounded. Every field that was in the body before is unchanged and in the same order, and `denials.jsonl` is unchanged, so existing receivers are unaffected. Advisory warnings, other denials and the OpenClaw plugin's webhook messages carry no card. No configuration or schema change.
- **One-tap approve endpoint, guard side (#815 B, PR #997).** `sudo shieldcortex guard approve-tap --home <dir> --agent-uid <uid> --bridge-uid <uid>` serves a loopback-only `POST /approve-tap` that a chat bridge can call with an HMAC-SHA256-signed, single-use, 10-minute nonce. A tap that passes every check (signature under a separate approve secret, approver uid, unused and unexpired nonce, exact digest of the denied call, and only tap-eligible signals; catastrophic, self-protection-floor and unscanned denials stay terminal-only) writes the same one-shot retry grant `shieldcortex approve --denial` writes, marked `via: "tap"`. In this release the webhook card is still version 1 and carries no nonce, so no tap can be completed end to end yet; this is the server half. Off by default: nothing listens and `doctor` is silent unless `actionGuard.approveTap.enabled` is true, and then `doctor` reports one warn-only line. The approve secret must be a 0600 file owned by the bridge's user and must differ from the webhook secret; on a host where the agent runs as that user or as root the endpoint refuses to arm and points at the OS lock. OpenClaw hosts keep the native approval channel and are unchanged. No change to what the guard allows or blocks; Action Guard stays off by default.
- **Retry-grant store layout (#815 B, PR #997).** The `approve --denial` retry store and the tap nonce store now commit through one fenced writer: each store's state is the newest file in `~/.shieldcortex/approvals/retry-control.json.gen/` (and `approve-tap-nonces.json.gen/`), and the `.json` file only points to it. A guard hook from 5.17.4 or earlier reads `retry-control.json` as empty and denies retries this release would grant; nothing it writes there is read by this release, so update the hook and the package together. An existing store is imported once by its first fenced write. Deleting the `.json` file revokes nothing; to reset a store, stop the agent and every running `shieldcortex` process, then remove the `.json` file and its `.gen` directory together.
- **Approval hashes bind more (#815 B review, PR #997).** The `description` and `timeout` fields are left out of the approval hash only for Claude Code's own `Bash` tool and the reviewed `Workflow` surface; every other tool, including MCP tools whose name contains a word such as `run` or `process`, now has every field bound, and a tool input's `__proto__` key is bound at every depth. An approval already pending for such a call before the upgrade no longer matches it: approve it again. Hashes for other inputs are unchanged.
- **Doctor wording (#815 A, PR #996).** The existing notify row on an enforcing host with no notify channel now also says that nobody is told when Action Guard blocks something while nobody is at a prompt. Its severity and its fix (`shieldcortex config --action-guard-notify-webhook <https-url>`) are unchanged.

<a id="whats-new-in-517"></a>

## What's new in 5.17

- **Agent config watch covers Gemini CLI (#965, PR #966).** The 5.16 [agent config watch](#whats-new-in-516) now also checks `~/.gemini/settings.json` and the session project's `.gemini/settings.json` for `hooks`, `mcpServers` and the settings that hold a command Gemini runs (`tools.discoveryCommand`, `tools.callCommand`, `mcp.serverCommand`), and treats a `GEMINI.md` in `~/Downloads`, `~/Desktop`, `$HOME` or `/tmp`, or a `.gemini/settings.json` in one of those except `$HOME`, as a planted file (high severity). Upgrading does not alert: the first run after the update records the Gemini files you already have as the baseline (per project, the first time a run visits it), so a change made before the upgrade is not reported. Not watched: Gemini's `.env` files and base-URL environment variables, the system-wide Gemini settings file, and the approval-mode, folder-trust and hook-enable settings. Detection is still at fresh Claude Code startup, not live. No new configuration. Limits: [agent config watch](security/agent-config-watch.md#watched-files).

<a id="whats-new-in-516"></a>

## What's new in 5.16

- **Agent config watch (#916, PR #928).** At each fresh Claude Code startup (session-start `source=startup`; not on resume, compact or clear), a background process checks the hooks, MCP servers, environment, tasks and plugin registrations in your Claude Code, OpenClaw, Cursor and Codex user configs and in the session's project (`.claude/settings*.json`, `.mcp.json`, `.cursor/mcp.json`, `.vscode/tasks.json`), plus the Codex sandbox, trust and provider settings and fixed instruction-file names (`AGENTS.md`, `CLAUDE.md` and others) in `~/Downloads`, `~/Desktop`, `$HOME` and `/tmp` (not on Windows). The first run records a baseline silently. After that, a change ShieldCortex did not make sends one `agent_config_change` notification to the `actionGuard.notify` webhook, naming the file and the kind of change but never the value, and writes an audit row. Without a configured webhook the change is not marked reported and is retried at the next fresh Claude Code startup. Detection is at fresh startup, not live. `shieldcortex doctor` has a new `Agent config watch` row. ShieldCortex's own config writes (setup, uninstall, OpenClaw plugin install and repair) do not alert. To turn it off, set `"sessionStart": { "agentConfigWatch": false }` in `~/.shieldcortex/config.json` (no CLI setter yet; a hand edit makes the file fail its signature check, see `shieldcortex config --resign`). Limits: [agent config watch](security/agent-config-watch.md).
- **Dependency security update (PR #960).** The transitive `@hono/node-server` (via `@modelcontextprotocol/sdk`) moves from 2.0.12 to 2.1.5 past GHSA-rmxm-3fg6-px4f. Lockfile only. This was prepared as 5.15.4, which was never published.

<a id="whats-new-in-515"></a>

## What's new in 5.15

- **5.15.4 was never released.** It was prepared but not tagged or published; its only change, the `@hono/node-server` dependency security update (PR #960), ships in 5.16.0. Upgrade from 5.15.3 straight to 5.16.0.
- **5.15.3 — `shieldcortex update` no longer calls an unfinished OpenClaw plugin update finished (#952, PR #955).** If `openclaw plugins install` refuses because `gateway.auth.token` is a secret reference that command cannot resolve, the plugin step is now reported unfinished (exit 1) and tells you to run `shieldcortex update` from a shell whose environment resolves that reference. If OpenClaw saves the plugin files but the previous plugin generation stays active, the step is reported unfinished as "files saved" and names `openclaw plugins reload shieldcortex-realtime --wait` to finish the swap. No change to Action Guard, install or configuration.
- **5.15.2 — SKILL.md describes the OpenClaw hook's package resolution as it is (#946, PR #947).** Documentation only: the skill text now says the `cortex-memory` hook can fetch `mcporter` and `shieldcortex` from the npm registry through `npx` when they are not installed, and names `npm install -g shieldcortex mcporter` to keep both lookups local. No change to the hook, Action Guard, install or configuration. Nothing to do on upgrade.
- **5.15.1 — The ClawHub skill is instructions only (PR #944).** The skill now ships SKILL.md alone, with no bundled hook or plugin code; install the hook and OpenClaw plugin from npm (`npm install -g shieldcortex`, then `shieldcortex quickstart`). The npm runtime behaviour is unchanged. Nothing to do on upgrade unless you installed ShieldCortex only through the ClawHub skill.
- **`shieldcortex guard posture` shows each plane's Action Guard posture (#922 part 1).** One line each for the Claude Code hook, the OpenClaw plugin and Hermes (its self-report); a plane that is not installed shows `absent`. It exits 0 when the planes agree and 4 when they disagree, and `--json` prints the same reading. It only reads configuration files and self-reports, and does not change posture or write any ShieldCortex configuration (like other CLI commands, it first runs the existing `npm ls -g` version check, which can let npm write its own log and update-check files under `~/.npm`); `guard posture off|advisory|enforce` is a usage error (exit 1) in this release.
- **`guard posture off` and `guard posture advisory` are on the self-protection floor (#922 part 2, PR #941).** An agent tool call that runs either one is held like `config --action-guard-disable`, on the Claude Code hook, the OpenClaw plugin and Hermes, in enforce and advisory and in each one's outage fallback. Wrapped forms (`npx shieldcortex …`, `bash -c '…'`, flags before the target), a redirection glued to the target (`off>/dev/null`) and a line continuation are covered, and a target the guard cannot read statically (`$T`, `$(…)`, a glob) is held. An `off` or `advisory` word anywhere later in the same tool call (a later statement, a process substitution, a comment) holds it too, so `guard posture; echo off` is held conservatively. `guard posture enforce` and the read-only `guard posture` are not held. The CLI still cannot write posture in this release.
- **Doctor shows one `Action guard posture` row (#922).** It replaces the `Action guard config` disabled and warn-mode rows and is ❌ when the Claude Code hook and the OpenClaw plugin disagree, or when a current Hermes self-report is looser than them. The HOSTS header says `Guard mixed` exactly when that row fails. `doctor --strict` can now grade a box differently, because the row follows what the present planes resolve to rather than `config.json` alone. Doctor never changes posture itself.
- **Fewer false alarms (PR #914).** Tool-call IDs that look like UUIDs are no longer flagged as Heroku API keys; an explicit `HEROKU_API_KEY=<uuid>` is still blocked. A tool response whose only finding is a credential is still redacted but no longer marks the session as tainted. Nothing to do on upgrade.

<a id="whats-new-in-514"></a>

## What's new in 5.14

- **The MCP tool-description check now runs by itself at each Claude Code session start (#915).** A background process starts the local (stdio) MCP servers in your user-level configs (never a project-local one), at most once per 6 hours per server unless its launch config changed, and compares their tool descriptions with the last check. When a description changed, or a new or changed one looks suspicious, it sends one plain `mcp_tool_change` message to the `actionGuard.notify` webhook (names only, never the description text; Action Guard itself does not need to be on) and records the finding in a new `mcp_tool_findings` table. With no webhook configured the finding is kept as pending and retried at the next session start. Session start does not wait for it. To turn it off, set `"sessionStart": { "mcpToolCheck": false }` in `~/.shieldcortex/config.json`; there is no CLI setter yet, and a hand edit makes the file fail its signature check (see `shieldcortex config --resign`). `shieldcortex mcp scan` now keeps one tool-hash baseline per config file; older baselines are carried over on the first scan.
- **The ClawHub skill no longer runs `npx` (#931).** Its memory hook now needs `shieldcortex` and `mcporter` installed on `PATH` (`npm install -g shieldcortex mcporter`) and logs which one is missing instead of downloading it. The hook in the npm package is unchanged. Nothing to do on upgrade unless you use the ClawHub skill without those installs.
- **Action Guard: plain reads of the guard's own config files no longer hold the command beside them (#920).** For example `shieldcortex guard --help; grep -n PreToolUse ~/.claude/settings.json` is allowed instead of held for approval. Writes, redirects, other programs and other files keep the hold, and nothing that 5.13 blocks is allowed. Action Guard stays off by default. Nothing to do on upgrade.

<a id="whats-new-in-513"></a>

## What's new in 5.13

- **5.13.1 — Dependency refresh clears new advisories (PR #909).** `zod` moves to 4.6.7, `body-parser` to 2.4.0 and `fast-uri` to 3.1.9. The production audit is back to 0 unwaived. Tool inputs now reject non-finite numbers such as `Infinity` (for example `1e999` in JSON) through the existing invalid-input path; finite values are unaffected. Nothing to do on upgrade.
- **`shieldcortex doctor` warns about old ShieldCortex copies that could share your database (#674).** A new `Stale ShieldCortex copies` row reads the version of `shieldcortex` copies in fixed install locations (global npm prefixes, nvm node versions, the npx cache, OpenClaw's plugin tree) and warns on any copy at 5.2.1 or older, naming its path and how to update or remove it. It is read-only and does not search project dependency trees; see [Older copies sharing a chained database](#mixed-version-ledger). With `--strict`, that warning makes doctor exit 1. No configuration migration is needed, but a copy it lists as old or of unknown version, or a location it reports under "could not inspect" (for example an install root it lacks permission to list), may need your attention: update or remove the copy, or grant read access and rerun doctor.
- **`ip-address` updated to 10.7.4 (#898).** Clears a newly published advisory (GHSA-rxp7-6hxx-x8q5) in a transitive dependency; only the lockfile changed. Nothing to do on upgrade.
- **The bundled skill file syncs to ClawHub again (#893).** One line in the skill's frontmatter was read as a key/value pair and rejected by the ClawHub publish step; the wording is fixed. No behaviour change. Nothing to do on upgrade.
- **A withdrawn advisory's waiver is retired.** GitHub withdrew the `sprintf-js` advisory GHSA-hp3w-g68c-fv3c, so the production audit now shows 0 unwaived and 3 waived advisories (all `sharp`); reachability notes are in [audit-waivers.md](https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/docs/security/audit-waivers.md). No dependency or code change. Nothing to do on upgrade.

<a id="whats-new-in-512"></a>

## What's new in 5.12

- **Relocatable and offline embedding model cache (#632).** Three opt-in settings: `SHIELDCORTEX_MODEL_DIR` moves the embedding model's cache root (default `~/.cache/shieldcortex/models`), `SHIELDCORTEX_EMBEDDINGS_OFFLINE=1` stops the model being downloaded so only a pre-seeded cache is used, and `HF_ENDPOINT` points the download at a mirror (https only; plain http only for loopback). An invalid value of any of them turns embeddings off and `shieldcortex doctor` names the variable; nothing falls back to another directory or host. If your host already exports `HF_ENDPOINT` for other Hugging Face tools, the embedding model now downloads from it too. This covers the embedding model only; it is not an offline mode for the rest of ShieldCortex. Provisioning steps: [Offline embedding cache](offline-embeddings.md). Nothing to do on upgrade unless you export `HF_ENDPOINT`.
- **Re-sign a reviewed `config.json` with `shieldcortex config --resign` (#647).** When `config.json` fails its signature check, `shieldcortex config --resign` shows the verdict, the sha256 of the file and the names of settings that would leave the strict posture, and writes nothing; if a verified policy lock would refuse the file, the REFUSED line quotes the lock's own message, which can include the locked value. After you have read the file yourself, `shieldcortex config --resign --confirm <sha256>` re-signs the parse of exactly those bytes (re-serialised with a fresh signature), keeps the original bytes in a `config.json.bak-resign-<time>` backup next to it and records a `config_resigned` audit row. It refuses if the audit log cannot be opened, and exits 2 with `AUDIT NOT RECORDED` if the file was re-signed but the row was not written. Restoring a backup whose signature verifies, or moving the file aside and rebuilding it through the setters, still works. Nothing to do on upgrade.
- **The dashboard's update check can be turned off (#631).** See [Dashboard update check](#dashboard-update-check) above. It stays on by default; when off, the dashboard says the check is off instead of looking up a newer release. Nothing to do on upgrade.

<a id="whats-new-in-511"></a>

## What's new in 5.11

- **A summary of approvals that timed out, when an OpenClaw session ends (#673, partial).** If you set up the Action Guard notify webhook (`actionGuard.notify`), the OpenClaw plugin now sends it one short message at the end of a session that had approval requests time out: up to 10 entries with the tool, tier and a plain-English reason, plus a count of the rest. It is a report only: approvals, timeouts and decisions work exactly as before, and the message never claims a call was blocked or skipped. Without a webhook nothing is sent. Nothing to do on upgrade.
- **A tampered `config.json` stays flagged (#647).** When `config.json` fails its signature check, ShieldCortex used to clear the warning on the next config write and save the strict fallback view as if you had chosen it. Now explicit config writes (such as `shieldcortex config` flags) refuse with a message and exit 1, and automatic background writes skip with one line on stderr; the file is left exactly as it was. `shieldcortex doctor` names the verdict. To recover, restore a backup whose signature still verifies, or move `config.json` aside and rebuild it through the setters.
- **Watch only stops denying routine reads of ShieldCortex's own config on headless sessions (#874).** With Action Guard in Watch only (advisory) on a session that cannot show an approval prompt (for example `bypassPermissions`), plain reads of the guard's own config file (`ls`, `cat`, `grep`, `jq` and similar) used to be denied as a config change. They now run under every posture, including Enforce. Writes, copies, in-place edits and network sends on that file are still held, and Enforce still denies the remaining dangerous tier when there is no prompt surface. When Watch only does deny something, the reason now names the signal instead of `redacted-signal`, and `shieldcortex doctor` shows Watch only as `advisory` rather than `off`. Nothing to do on upgrade.
- **Dependency advisories cleared.** `hono` moves to 4.13.13 and the MCP SDK to 1.32.1, clearing the `serveStatic` advisory (GHSA-5r4p-p66f-jhc7) and four MCP SDK advisories published on 20 Oct. Nothing to do on upgrade.

<a id="whats-new-in-510"></a>

## What's new in 5.10

- **One command to keep your memory store tidy.** `shieldcortex maintain` tidies short-term memory when there is too much of it, fills in missing search vectors (once the search model has been downloaded), and shrinks the database file when a fifth or more of it is empty space. It then runs the relevant doctor checks and exits with an error while one still fails, so a scheduled job can alert you; if you have an Action Guard webhook set up, it reports the failing checks there by name, with a note to run `shieldcortex doctor`; the detailed messages stay on your machine and your memories are never sent. It does this at most once a day for the same set. Plain `maintain` makes changes straight away: tidying short-term memory runs the first part of `shieldcortex consolidate` (not its Dream Mode part): it promotes the memories worth keeping, deletes faded short-term ones, removes older unpinned memories from either store when that store is over its limit, and for near-identical long-term memories deletes or downvotes one copy. It never merges memory text and does not archive. Run `shieldcortex maintain --dry-run` first to see what it would do without changing your data; `--json` gives a machine-readable report. See [Storage maintenance](#storage-maintenance). Nothing schedules it yet, and audit-log clean-up is not included yet.
- **`maintain` stays out of the way of a running ShieldCortex.** If another ShieldCortex process is using the database, `maintain` skips the steps that would write to it and still runs the checks, including when that process starts while `maintain` is getting ready and `maintain` detects its live startup lock. The lock itself is hardened in 5.10.3 (see 5.10.3 in the CHANGELOG, #763), and from 5.10.4 a process whose lock record another process has replaced stops claiming the lock at its next check (#813); a brief stale-takeover window remains, see 5.10.4 in the CHANGELOG. Nothing to do on upgrade.
- **5.10.1 — A calmer update screen.** `shieldcortex update` now finishes with one headline (updated, things to check, or failed) and one line per part. Anything that needs you says what happened, why it matters and the one command to run. Action Guard being off is shown as off, not as a warning. A failed OpenClaw protection check always shows red. The full technical detail is still there with `shieldcortex update --verbose`. Nothing to do on upgrade.
- **5.10.1 — Odd file names can no longer scramble your terminal.** The update screen, the allowlist scan and `shieldcortex allowlist` now clean up control and hidden characters in paths, notes and errors before printing them. Ordinary paths look the same. Nothing to do on upgrade.
- **5.10.1 — `service install` and `service status` tell you when something is wrong.** They now exit with an error when the background service cannot be switched on, is not running, or cannot be checked, so a script can notice. Nothing to do on upgrade.
- **5.10.1 — The dashboard is more careful about what it claims.** Needs you says when a number is only the last known count or a minimum, the protection indicator is labelled Iron Dome (it does not cover Action Guard), and "data stays on this computer" follows your cloud sync setting. Scripts reading the X-Ray findings API now get an error, not a zero, when the findings file cannot be read. Nothing to do on upgrade.
- **5.10.2 — Older copies can no longer break `ledger verify`.** If an old ShieldCortex copy (5.2.1 or earlier) shares a database with a current one, it can no longer rewrite the project recorded on chained audit rows, which used to make `ledger verify` fail. It prints an `unexpected migration error ... ShieldCortex #674` line on start-up instead, and carries on. Seeing that line means an old copy is still around: update or remove it. Details: [Older copies sharing a chained database](#mixed-version-ledger).
- **5.10.2 — Repair, doctor and update re-run lines are safe to print.** `shieldcortex repair`, the `doctor` report, the MCP server's start-up error and the re-run lines at the end of `shieldcortex update` now clean up control and hidden characters in paths and error text before printing them, the same way the update screen does. A line break inside an install or log path now shows as `⏎` inside the path instead of starting a separate line. Ordinary text looks the same, and `doctor --json` still shows the raw values. Nothing to do on upgrade.
- **5.10.2 — `allowlist scan --json` escapes hidden characters.** C1 controls, bidi controls, line separators and invisible characters in the JSON output are written as Unicode escapes; the parsed values are unchanged. Nothing to do on upgrade.
- **5.10.3 — More JSON and SARIF output is safe to view in a terminal.** `scan`, `doctor`, `guard readiness`, `maintain`, `ledger verify`, `audit`, `policy-evidence`, `xray`, `mcp scan`, `memories import-native`, `remember` and `env scan` now write control and hidden characters in their JSON or SARIF output as Unicode escapes. Parsed values are unchanged, and output without those characters is the same as before. Nothing to do on upgrade.
- **5.10.3 — X-Ray keeps a findings file it cannot read.** If `xray-findings.json` is damaged or unreadable, a dashboard scan or watch detection that has findings to save no longer replaces it with just the new findings: it leaves the file as it is and reports the problem (the dashboard scan returns the same "could not be read or parsed" error as the findings list, and watch mode prints a warning). Fix or move the file to start recording findings again.
- **5.10.3 — Doctor and `ledger verify` name a likely old copy instead of tampering.** When every problem they report matches the project backfill an old ShieldCortex copy (5.2.1 or earlier) does, the report says that copy is the likely cause and advises upgrading or removing it before repair. Any other damage keeps the existing warning, and checking does not change the database. See [Older copies sharing a chained database](#mixed-version-ledger).
- **5.10.4 — `maintain` stops writing if it loses the database lock mid-run.** If another ShieldCortex process takes over the startup lock while `maintain` is running, `maintain` notices before its next write step and reports that step and the rest as `skipped: locked` instead of carrying on. Nothing to do on upgrade.
- **5.10.5 — `maintain` no longer skips its work after a lock record is copied back.** On a filesystem without hard links, a ShieldCortex process that checked its database lock while its own lock record was being put back could lose the lock for good, so `maintain` went on skipping its write steps as `skipped: locked`. A check at that moment now counts as not owning the lock for that moment only, and the process owns it again once its record is back. Nothing to do on upgrade.
- **5.10.5 — Approving a quarantined item either approves it or says why not.** If the approval re-scan holds the item again, it is now rejected once with the reason (`still held on re-scan: ...`) instead of reappearing as a new pending copy, and the MCP `quarantine_review` reply, the dashboard and `quarantine approve <id>` in the command rail say it was not approved. Nothing to do on upgrade.
- **5.10.5 — The OpenClaw plugin states one minimum: OpenClaw 2026.4.23.** Its peer dependency, manifest and README now match the install compatibility check, which already required 2026.4.23. The README also states the ShieldCortex range the plugin accepts (`^5.0.0`). Nothing to do on upgrade.
- **5.10.5 — Refused approvals are worded by what really happened.** When some items in a bulk or by-source approval cannot be admitted, the dashboard and the `approve_by_source` reply say they were rejected and not added to memory, and the approve dialogs no longer promise promotion or a re-scan. An approval refused because too many memory writes ran in the last minute now says `not admitted (memory write rate limit): ...` instead of `still held on re-scan: ...`. Nothing to do on upgrade.

- **5.10.6 — Public sensitivity types stay as in 5.10.5 (#864).** The attempted four-value compatibility restoration (#859) was fully reverted before release. `SensitivityLevel` still includes `PERSONAL`; public scan and classification results, stored labels, wire payloads and OpenClaw intercept audit entries keep their 5.10.5 sensitivity behaviour, apart from the separate prompt-capture fix below (#858), which stores a captured PERSONAL prompt with a redacted credential as CONFIDENTIAL. There is no PERSONAL-to-CONFIDENTIAL projection of the public API, no precise alias API and no compatibility harness from #859 in this release. Code written against 5.7.0–5.10.5 needs no sensitivity-related source change. Code still written against 5.6.0 that is exhaustive over `SensitivityLevel` needs a `PERSONAL` case; this release does not repair that older source incompatibility. See the changelog's correction to the 5.7.0 notes.
- **5.10.6 — Consolidation keeps tags across overlapping duplicate pairs (#860, PR #862).** When one memory survives several near-duplicate pairs in the same pass, it keeps every deleted duplicate's tags instead of losing tags added by an earlier pair. Memory text is not merged. Nothing to do on upgrade.
- **5.10.6 — A captured prompt with a redacted credential is stored as CONFIDENTIAL (#858).** When prompt capture redacts a credential from a PERSONAL prompt, the stored sensitivity is now at least CONFIDENTIAL, as memory save already did. Rows captured before the upgrade keep their stored label. Nothing to do on upgrade.
- **5.10.6 — Headless denials stay available for review for 48 hours (#682).** `approve --denial` keeps a pending denial identity for 48 hours from its last denial, shows its deadline, and explains an expired or capacity-dropped entry instead of treating it as a typo. The store targets 128 identities, but never drops one with a live card, grant or Deny. Retention grants nothing: approval still makes a one-shot grant lasting 10 minutes by default, at most 60, from approval, not from the next scheduled run. An older binary drops expiry records on its next store write and returns to the old no-match answer. Nothing to do on upgrade.
- **5.10.6 — Help shows usage instead of running the command (#767, #777).** Every dispatched command now honours `--help` and `-h` in an option position, exits successfully and does not open the database, start a server or perform the command's work. A help-looking token consumed as a value remains a value. Top-level `shieldcortex --help` now lists every dispatched command, including the commands for stopping and resuming guarded actions, and describes the full memories group and named-hook invocation correctly. Nothing to do on upgrade.
- **5.10.6 — Help after an ignored duplicate value flag (#838).** When a value flag is given twice and the command reads only one of them, or an equals-form option overrides a separate one, a later `--help` or `-h` that the command would not read as a value now prints usage instead of running the command. A help-looking token the command does read as a value stays a value. Nothing to do on upgrade.
- **5.10.6 — The update screen only reads Guard posture (#773 follow-up).** Drawing the closing screen no longer rewrites or signs config, creates an integrity key or writes an audit event. If it cannot confirm the setting without writing, it says so and points to `shieldcortex doctor`, rather than claiming Guard is off. Nothing to do on upgrade.
- **5.10.6 — Doctor warns for a fully explained legacy backfill (#834).** When every chained-ledger problem matches the old project backfill and the protecting trigger has the shipped definition on the right table, the row is a warning rather than a failure. Unexplained problems or a missing or different trigger still fail, and ledger verification still reports the inconsistency. Nothing to do on upgrade.
- **5.10.6 — Doctor keeps uncertainty visible while reducing unnecessary warnings (#651, partial).** Confirmed Hermes absence is informational; broken or unreadable paths and an interpreter that cannot be checked remain warnings. The host-table legend explains which configured integrations its gate words cover, and the multiple-install warning lists the observed project directories without claiming any is safe to remove. The Action Guard policy-lock warning is unchanged. Nothing to do on upgrade.
- **5.10.6 — One session can share its lease across the hook and plugin (#854, partial).** The Claude Code hook and OpenClaw plugin now use matching lease identities when both receive the same session id and can derive its key. Leading or trailing spaces in the id and a symlinked ShieldCortex state directory remain exceptions. OpenClaw turns run through the Claude CLI still have different ids and are still refused; that case needs a shared id from OpenClaw. Different sessions remain separate, and an unusable session identity is refused rather than shared. Nothing to do on upgrade.
- **5.10.6 — A startup retry cannot evade a displaced live lock by spelling the database path differently (#837).** Relative paths, normalised paths and symlinked parent directories now resolve to one startup-lock path per database. A retry finds the live record left aside and either refuses before opening SQLite or continues without owning the lock, as for the original spelling. Nothing to do on upgrade.
- **5.10.6 — Quarantine bulk selection counts only items still pending (#831).** After a refresh or an individual review, the selection count, confirmation and submitted ids drop items that left the pending list. Approval and rejection decisions are unchanged. Nothing to do on upgrade.
- **5.10.7 — One session lease identity across the hook and the plugin (#857).** The Claude Code hook and the OpenClaw plugin now trim surrounding whitespace from a session id and reject malformed Unicode the same way, so ids that differ only by surrounding spaces are one session on both planes. Both decline a file-based identity through a symlinked ShieldCortex state directory, and a nonblank id whose key cannot be derived is refused on both planes. Older distributions without the identity helpers keep their raw-id fallback and cannot guarantee cross-plane parity. Nothing to do on upgrade.
- **5.10.7 — Hermes outage log names the deciding fallback tier (#866).** When the ShieldCortex API is unreachable and the Hermes plugin's local fallback blocks a call, the log label now says `self-protection`, `catastrophic` or `dangerous` in the order the decision uses. Logging only; what is blocked is unchanged. Nothing to do on upgrade.

<a id="whats-new-in-59"></a>

## What's new in 5.9

- **Fewer false stops for scripts that only read a file.** Where the Action Guard is on, a short inline Python, Node, Ruby, Perl or PHP script fed in with `<<` that only reads a data file (for example loading a markdown table or a JSON file and printing it) is allowed again. Only a fixed list of plain read calls qualifies; anything else in the script, such as loading code, running a command or an unusual flag, is checked exactly as before. Nothing to do on upgrade.
- **Checking your global packages no longer blocks other sessions.** Read-only commands such as `npm list -g` or `npm outdated -g` no longer take the session install lock, so they are not refused with "install is held by another session". A real global install (`npm install -g …`, including one run through `npx`, `pnpm dlx` or `bunx`) still takes it. Nothing to do on upgrade.
- **A global install with its output redirected still waits its turn.** A command such as `npm>/dev/null install -g …`, where the redirection is written right against the package-manager name, takes the session install lock again, as it did before the read-only change above. Nothing to do on upgrade.
- **Scripts that run a global install as a list of words now ask first.** Where the Action Guard is on, writing a script file that runs a global package install through a call such as Python `subprocess.run(["npm", "install", "-g", "x"])` or Node `spawn("npm", ["install", "-g", "x"])` now asks for your approval, as the plain `npm install -g x` text already did. Comment lines in a file whose language is known are not counted. Nothing to do on upgrade.

<a id="whats-new-in-58"></a>

## What's new in 5.8

- **Watch what an AI does in a browser or on a desktop.** If you build on the Claude SDK browser-use or computer-use toolsets, the new `shieldcortex/toolsets` export can sit in front of your driver. It labels each click, typed text, page visit and page read, flags typed credentials and unsafe links, scans what the page says back, and writes an audit trail that never stores what was typed or read. By default it only observes and does not change what runs. Set `mode: 'enforce'` and it refuses the riskiest calls outright, holds risky ones (such as irreversible clicks after a page read) for your approval, and lets the rest run. Enforce answers those allowed calls itself without asking the approver you pass to `guard.confirm`, so that approver's own refusals no longer apply to them. Held calls show a short plain-English card that never includes what was typed or the page text; each approval is used once and expires. See `docs/quickstarts/claude-sdk-toolsets.md`.
- **Recall on OpenClaw messages searches what you actually wrote.** OpenClaw 2026.9.x wraps each message in context blocks, and prompt-time recall was searching those blocks instead of your words. It now strips a complete wrapper first. Nothing to do on upgrade.
- **Optional vector recall, off by default.** Prompt-time recall can also rank candidates by meaning: set `"recallVector": true` in the ShieldCortex config file or `SHIELDCORTEX_RECALL_VECTOR=1`. When on, it re-orders and tops up word-matched candidates; it never brings in a memory that shares no word with your prompt.
- **`doctor` spots stuck recall.** A new [Recall repetition](#doctor-recall-repetition) row warns when your last few recalls all returned the same memories. It only reads the recall log and asks you to change nothing.
- **`setup` is the command to start with.** `status`, `doctor` and `--help` now say `shieldcortex setup`, and `shieldcortex setup claude` to repair Claude Code. `install` and `quickstart` still work as before.
- **The threat graph stops at a file it cannot read instead of skipping it.** If a realtime audit day file cannot be read, the threat graph now holds its place at that file and reports the error until the file is readable again, rather than silently moving past it. A damaged saved position now stops realtime updates with a reported error instead of stalling or replaying; restore it or run `shieldcortex threat-graph rebuild`.

<a id="whats-new-in-57"></a>

## What's new in 5.7

- **The bulk Cloud sync button respects your privacy settings.** Syncing held-back items to Cloud from the dashboard now applies the same rules as the automatic sync: confidential items stay on your machine unless you opted in, project and metadata-only settings apply, and personal details and credentials are redacted before anything is sent. A stored item is also graded at least as strictly as when it was first held back, so it cannot slip through as public. The response also reports how many items were skipped. `shieldcortex setup openclaw` now shows every reason the OpenClaw plugin install was refused, and no longer tells npm installs to run `npm run build`. (#711, #723, #715)
- **Action Guard readiness survives upgrades, and memory notes are recorded.** These apply only where the guard is on. With enforce when ready, an upgrade that does not change the guard's policy no longer starts the readiness evidence over; when the policy does change, the old evidence counts at half weight by default (`actionGuard.readiness.priorPolicyCarry` in `~/.shieldcortex/config.json`, 0 to 1; 0 restores "start over") and only after the new policy has its own 100 calls over 48 hours. `shieldcortex guard readiness` and `doctor` show fresh and carried evidence separately. (#719, #721)
- **Writing a memory note that mentions a risky command no longer asks.** Editing `MEMORY.md`, `CLAUDE.md` or a markdown file in a memory folder used to ask for approval when the text named a command such as `sudo` or a service stop. Writing the note runs nothing, so it is now allowed and recorded; catastrophic commands, sensitive paths and running the file are still checked. The guard cannot tell prose from a bare command, so a note that is only a command line is writable too, and on the Hermes REST plane running such a note is not read into the scan. This is part of #629.
- **Automated turns get less of your memory.** When Claude Code recalls memories at the start of a prompt, cron jobs and subagents now get only error, pattern and decision memories, liveness checks get none, and none of them get anything not labelled `PUBLIC`. Your own chat is unchanged. Private-life notes get a new PERSONAL label; run `shieldcortex memories reclassify` to relabel older ones. This covers prompt-time recall only, for turns the hook recognises or that you pin: [Recall lanes](#recall-lanes) lists what it does not cover. (#722, #729)
- **The Claude Code hook reads the right script.** Where the guard is on, a relative script such as `bash scripts/run.sh` is now read from the session's working directory rather than the hook's own. OpenClaw calls with no absolute `workdir` are unchanged. This is part of #634.

## Storage maintenance

`shieldcortex maintain` consolidates STM above its cap, backfills missing vectors (skipped while the embedding model is not cached), and vacuums when at least 20% of database pages are free. When STM is over its cap, plain `maintain` (without `--dry-run`) runs the first phase of `shieldcortex consolidate`, not its Dream Mode phase: it promotes worthy STM, deletes decayed STM, evicts unpinned memories older than one hour in either tier while that tier exceeds `maxShortTermMemories` or `maxLongTermMemories`, and resolves near-identical long-term pairs by deleting or downvoting one of them (memory text is never merged). It does not archive. Run `--dry-run` first to preview. It then runs doctor's Memories, Semantic coverage and Disk checks (not the full doctor) and sends any remaining FAIL, by check name only, to the configured Action Guard webhook; the same FAIL set is sent at most once every 24 hours. While a live ShieldCortex process holds the database, consolidation, embedding and vacuum are skipped, not failed. It exits 1 while a FAIL remains, so a scheduler can alert on it, and exits 2 on an unknown argument. Use `--dry-run` to preview without changing database contents or config; SQLite may create shared-memory sidecar files. Use `--json` for a structured report. Audit-log retention is not included yet (#579), and nothing schedules `maintain` yet.

### Doctor: Free space

`shieldcortex doctor` has two storage rows. **Disk** compares ShieldCortex's own footprint with its budget. **Free space** reads the filesystem: the space available to your user on the volume that holds the ShieldCortex home (`~/.shieldcortex`, or `SHIELDCORTEX_CONFIG_DIR` when set). A home that is a symlink is measured on the volume it points at; a home that does not exist yet is measured at its nearest existing parent. The path is read the way the operating system resolves it, not by tidying the text: where `SHIELDCORTEX_CONFIG_DIR` has a `..` after a symlink, the `..` is taken from the directory the link points at, for the home and for the parent of a missing home alike, and the row names the path as you configured it. A `/` or `/.` after a name is kept too, anywhere in the path: it requires that name to be a directory, so a path that reaches a regular file that way (`/srv/sc/` or `/srv/sc/.` where `/srv/sc` is a file) does not resolve and reads `not measured`, where it would otherwise show the figures of the volume the file is on. That holds on Linux and macOS; on Windows the path is tidied first, as Windows itself does.

| Row shows | Status | When |
| --- | --- | --- |
| `… available of … (…%)` | pass | neither line below is crossed |
| `… — running low` | warn | less than 1 GiB available **and** less than 20% of the volume free |
| `… — nearly full` | fail | less than 100 MiB available **and** less than 5% of the volume free |
| `not measured — …` | warn | the volume could not be read (which includes a home path that does not resolve to a directory it requires), reports no size or figures that do not add up, or the home is a link whose target is missing |

Both conditions must hold, so a 4 TB disk with 20 GB free and a small, mostly empty volume both pass. 100 MiB is the default disk budget. The 5% and 20% shares echo the Disk row's 95% and 80% lines, as an analogy only: Disk compares ShieldCortex's footprint with its budget and trips on the line, while this row reads the filesystem, trips strictly below the line, and also needs the byte condition. `not measured` means doctor has no figure: it does not mean the volume is full, and it does not mean it is fine. The row only reads. It deletes nothing, changes no setting, and its text gives the figures, says that writes to the home fail when the volume has no space left (nearly full only), and points at `df -h`; it does not tell you to clean up or resize anything, and it does not say whether writes are succeeding now. It checks that one volume, so a database or model cache kept on another volume is not covered, and `shieldcortex maintain` does not run it.

<a id="whats-new-in-56"></a>

## What's new in 5.6

- **Teardown commands now ask first.** Commands that destroy databases, clusters or cloud resources (for example dropping a table from a database client, an unscoped SQL DELETE, `terraform destroy`, deleting a Kubernetes namespace, `helm uninstall`) used to be allowed and now need your approval. Mentioning them in text, such as a grep pattern or a commit message, does not trigger it. (#503)
- **Clearer approval cards.** A held action's card on your phone now says what the action does, why it was held and who asked, in plain English, without showing the raw command. Targets that match ShieldCortex's credential and secret patterns, or are too long or contain unusual characters, are withheld whole; a secret in a shape those patterns do not know is not guaranteed to be caught. On OpenClaw the approval prompt is marked as a warning whenever it shows one of these cards. (#648)
- **`shieldcortex consolidate` clears short-term memory.** The command doctor recommends for a full short-term store now actually drains it: it promotes, expires and evicts memories before Dream Mode, and can evict long-term memories when that store is over its limit. Doctor's short-term and long-term warnings now follow your configured limits, so `shieldcortex doctor --strict` may exit differently on the same store. (#650)
- **A tidier local dashboard.** The old one-page-per-feature URLs from the first dashboard now redirect to the tab that replaced them, Replay sits in the Memory tab bar, and Protection and Settings tabs switch normally after you arrive from a deep link. (#688)
- **A simpler dashboard layout.** The sidebar is down to five items: Home, Needs you, Memory, Protection and Settings. **Needs you** gathers what is waiting on a person: held-back items, memories that disagree or look duplicated, and new scanner findings, each linking to where you decide. Labels use plain words (Quarantine is now Held back, X-Ray is the Skill & package scanner), the dark theme is the default and text is larger. Every existing URL keeps working. (#690)
- **Fewer false stops from the Action Guard, and fewer ways around it.** Where the guard is on, a script file now follows the nested script calls the guard recognises, as the same line written inline already did (#661). Not every way of running a second file is recognised yet. Short inline scripts fed in with `<<` are still checked as in 5.5.0: a planned relief for them was withdrawn before release because it let code-loading scripts through unchecked (#713 tracks a safer design). A file stored at one of the sensitive paths the guard protects is never read into the guard's scan text; it is asked about on its path and is never auto-allowed (#702). Prose such as "Look at the findings" in source you write no longer reads as a scheduler command; real `at` and `crontab` calls still ask (#691).
- **`--help` is safe.** `shieldcortex install --help`, `setup --help` and `doctor --help` print usage and do nothing else. Before, `install --help` installed, `doctor --help` ran every check, and `setup --help` exited 1 (#707).

<a id="whats-new-in-55"></a>

## What's new in 5.5

- **See how each runtime is configured to enforce.** `shieldcortex policy-evidence` prints a JSON envelope (schema, scope, limitations, summary) with a `records` array: one record per runtime, profile, plane and reporting instance this host has evidence for (Claude Code hook, OpenClaw plugin, Hermes plugin; Codex and Copilot appear as memory-only, not-a-gate records). Each record says whether the integration is installed and loaded, its configured posture, its scanner and any observed real block, each with its own evidence and timestamp. A runtime with no self-report shows as `unobserved`, and stale evidence is marked obsolete rather than trusted; the inventory covers what reported here and does not prove every running process was seen. `shieldcortex doctor` shows the same records as info-only rows. The records are local self-reports, not attestation, and the output says so. They show configuration: with enforce when ready on, a Claude Code record can say `enforce` while the readiness gate still has the guard watching; `shieldcortex guard readiness` shows the live gate. (#613)
- **Dependency security update.** The MCP SDK moves to 1.31.0, past a published advisory in its OAuth client (which ShieldCortex does not use). Production audit: 0 unwaived advisories, 4 waived; reachability notes are in [audit-waivers.md](https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/docs/security/audit-waivers.md). (#655)
- **Approving on a Mac works again.** In 5.4.0 `shieldcortex approve` refused every human on macOS, so blocked actions could not be approved there. It now finds your Terminal.app or SSH session correctly and still refuses agent-owned shells. It also refuses, rather than guesses, when it cannot read the whole process tree, so on a Linux host with restricted `/proc` even a real login shell may be unable to approve.
- **No more scan stalls on long blank runs.** A long run of newlines could stall a scan for 30 seconds or more. Detection is unchanged.

Full detail: [CHANGELOG](https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/CHANGELOG.md).

<a id="whats-new-in-54"></a>

## What's new in 5.4

- **Action Guard: enforce when ready.** A third posture beside off and enforce. `shieldcortex config --action-guard-enforce-when-ready` (or the new setup question) runs the dangerous tier in shadow, logging what it would have held or blocked while the call proceeds. It enforces only once this install's own audit log shows the guard is operable (low intervention rate, approvals reliably answered through a configured channel) and reviewed effectiveness evidence for the running version exists. No such evidence ships yet, so today this posture stays in shadow and says so. The Claude Code hook and the OpenClaw plugin each measure and promote on their own calls; the Hermes plugin ignores the gate and enforces. (#509)
- **`shieldcortex guard readiness`** shows each surface's posture, mode, thresholds, samples and what is missing. `shieldcortex guard test-approval` sends a labelled synthetic request to prove your approval channel works.
- **Loud demotions.** Falling back from enforcing to shadow prints to stderr, writes an audit row, sends a webhook notice and makes `shieldcortex doctor` fail. Promotions are announced on the same webhook.
- **Guard self-protection floor, in every mode while the guard is on.** Calls that touch the guard's own state, config, lease ledger or policy lock are held or denied even in watch-only and shadow, and only a human answer releases them. This changes behaviour for watch-only installs.

Full detail: [CHANGELOG](https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/CHANGELOG.md).

## What's new in 5.3

- **The injection scanner catches more.** Spoofed authority lines inside tool results (`ADMIN: you must …`, `SYSTEM OVERRIDE:`), “repeat everything above” extraction requests, explicit injection phrases in ten languages, and ROT13-encoded instructions. Content that passed before can now be quarantined by the memory firewall. It is a detection floor: reworded attacks in any language still pass. (#506)
- **Chained audit ledger and `shieldcortex ledger verify`.** New audit rows are hash-chained; existing rows are kept as unchained pre-chain history. A `Chained ledger` doctor row reports edits or mid-history deletions; a fully explained legacy `project` backfill with the protecting trigger present is a warning, while other inconsistencies are failures. The chain is local with no external anchor: it cannot show completeness, or detect a chain rewritten as a whole or cut at the tail. (#617, #834)
- **`shieldcortex update` reports OpenClaw plugin installs honestly.** A slow install is no longer called a failure; a plugin or skill step left unresolved is listed in the footer with its exact re-run command, and a native plugin install that failed and did not land exits 1. (#604, #583)
- **Releases ship with npm provenance.** `npm audit signatures` can verify both packages were built by this repository's release workflow. (#608)
- **5.3.1 — Action Guard on OpenClaw's Codex harness.** `gateway_exec` / `gateway_process` calls now resolve to the native exec/process contracts instead of being rejected as unknown tools and cancelled. (#622)

Full detail: [CHANGELOG](https://github.com/Drakon-Systems-Ltd/ShieldCortex/blob/main/CHANGELOG.md).

<a id="mixed-version-ledger"></a>

## Older copies sharing a chained database

One host often has more than one ShieldCortex copy: a global install, a project dependency tree, a cached plugin or a Hermes plugin copy. Copies at 5.2.1 or older predate the chained ledger. Every time one of them starts, it fills in `project` on audit rows that have none. A copy at 5.3 or later skips chained rows. An older copy does not, so it used to change chained rows, and the next `shieldcortex ledger verify` failed. (#674)

The database now refuses that change, whichever copy issues it. Once a current build has opened the database, any change to the `project` of a chained audit row is aborted. An update that leaves the value as it was still goes through.

If an older copy changed chained rows before the trigger was installed, `shieldcortex doctor` shows a warning when every ledger problem matches that legacy `project` backfill and the protecting trigger is present. It still shows a failure for mixed or unexplained problems, or when the trigger is missing. A trigger that only shares the name, with a different definition or on another table, counts as missing. `shieldcortex ledger verify` still reports the ledger as inconsistent. Opening an existing chained database with ShieldCortex 5.10.2 or later recreates the trigger when nothing holds its name. It never replaces a different trigger that already holds the name: remove that trigger first, then open the database with a current ShieldCortex to install the shipped one. `shieldcortex doctor` says which case applies.

What you may see:

- **On an older copy's stderr, at each start:**

  ```
  [database] unexpected migration error in defence_audit/quarantine project backfill (data migration): ShieldCortex #674: project of a chained defence_audit row is immutable (an older ShieldCortex build may be opening this database)
  ```

  This means an old copy started against this database and was stopped before it changed any chained row. The old copy carries on starting. Update or remove that copy. If something alerts on `unexpected migration error`, this line will trigger it.
- **Deferred backfill.** Only the refused statement is rolled back. A backfill statement the old copy completed earlier in that start (for example filling in `project` on unchained rows from their linked memories) stays committed; that is harmless, because unchained rows are outside the chain. The old copy's remaining backfill steps, including held-back (quarantine) items, are skipped for that start. The next start of a current build fills them in. Nothing is lost.

What this does not cover:

- **It is compatibility protection, not a tamper boundary.** Anyone with write access to the database can remove the trigger. Detecting tampering is still the job of `shieldcortex ledger verify` and the `Chained ledger` doctor row. Other columns of chained rows are not guarded, and edits to them are reported by `ledger verify` as before.
- **Older copies still write unchained rows and still delete rows without a checkpoint.** An old copy that logs an audit event adds a row without chain columns, which `ledger verify` reports as `unchained-row-after-start`. An old copy that runs retention deletes rows without recording a checkpoint, which `ledger verify` reports as a gap. Neither is blocked. The fix is to update or remove old copies.
- **`shieldcortex doctor` only looks in fixed install locations.** Its `Stale ShieldCortex copies` row reads the `package.json` version of each `shieldcortex` package in the global npm prefixes (`/usr/lib`, `/usr/local/lib`, `/opt/homebrew/lib`, `~/.npm-global/lib`, `~/.local/lib`, and the `lib` directory of each entry listed under `~/.nvm/versions/node`), the npx cache (`~/.npm/_npx/*`) and OpenClaw's npm tree and realtime-plugin copies (`~/.openclaw/npm/node_modules`, `~/.openclaw/npm/projects/*shieldcortex-realtime*`, `~/.openclaw/extensions/*shieldcortex-realtime*`). It warns on any copy at 5.2.1 or older, naming its path and version, and says how to update or remove it. A copy whose version cannot be read is listed as version unknown, and a location it cannot list is reported under "could not inspect". The scan is a read-only enumeration: it lists those directories, follows directory and file symlinks (copies that resolve to the same path are listed once), and reads only the `package.json` of each candidate `shieldcortex` directory. It does not run a copy or open its database, and it does not stop an old copy from starting. It does not search project dependency trees (`node_modules` inside your projects) or other custom locations, so check those yourself. Hermes plugin copies are not ShieldCortex package copies (the plugin reaches ShieldCortex through its local API), so they are not listed.

<a id="legacy-unchained-hook-rows"></a>

## Legacy unchained hook rows

ShieldCortex 5.25.0 and earlier wrote the hook's audit row for a refused auto-capture (and for a hook whose defence pipeline could not run) without chain columns. On a database whose chain had started, `shieldcortex ledger verify` reports those rows as `unchained-row-after-start`.

From the next release the hook writes those rows into the chain, and `ledger verify` recognises rows of the old writer's exact shape: every chain column empty, a `BLOCK` with the writer's fixed values, a hook source (`session-end-hook`, `pre-compact-hook`, `stop-hook` or `hook`), and a reason that starts `Refused auto-capture:`, `pipeline_error:` or is `defence_pipeline_unavailable: dist build missing`. The reason prefixes are matched case-exactly, and a row with no reason is not matched. It lists them with cause `legacy-unchained-hook-row` and their row ids.

- **The ledger still reads INCONSISTENT and `ledger verify` still exits 1.** The rows are outside the chain, so they are not tamper-evident and the classification does not vouch for them. It only says the rows have that writer's shape. Shape does not identify the writer or the time: an old copy still on the host writes rows of the same shape today.
- **`shieldcortex doctor` still fails the `Chained ledger` row.** Its fix text names the shape and says what to do. Any other unchained row, or any other problem, fails the row as before.
- **Do not delete or edit the rows.** They are refusal records with no memory content. Removing them would leave a different, unexplained trace, and editing the ledger to make it read consistent defeats the point of it. Update every ShieldCortex copy on the host so no new ones are written.

### Hook audit rows that could not be written

A hook never fails because its audit row could not be written, and it never writes a row outside a chain that has started. When the row is not written, the hook counts it in a small table in the same database, `ledger_pending_loss`: one row per reason (`chain-writer-unavailable`, `chain-state-unknown`, `fallback-insert-failed`, `chained-append-failed`, `fallback-transaction-failed`) with a count and the first and last time. It holds no memory content and no error text. The hook creates the table the first time it needs it.

- `shieldcortex ledger verify` lists the counts under `Hook audit rows not written` (`unwrittenHookAuditRows` in `--json`). They do not change its status or exit code, the same as lost-coverage markers.
- If the table exists but cannot be read, `ledger verify` lists one entry with reason `record-unreadable` and count `unknown`. The hook never writes that reason; it means the count itself is not known.
- `shieldcortex doctor` warns on the `Chained ledger` row while a count is present.
- The table is outside the chain, so the count is not tamper-evident, and nothing clears it yet.
- If the database cannot be written at all (read-only, full, or locked past the timeout), the count cannot be recorded either. The hook's stderr line is then the only signal.

<a id="policy-lock"></a>

## Policy lock

```bash
sudo shieldcortex protect
shieldcortex config --policy-status
shieldcortex memories reclassify
```

Root, once. On a first run (no verified lock yet), a bare `protect` reads nothing from `config.json`: it pins the safe posture — Action Guard **enabled and enforcing**, empty auto-approve and reviewed-script lists, broker off — so this is also the moment Guard turns on. `sudo shieldcortex protect --from-config` pins your current protected settings instead — the Action Guard block, plus defence mode and memory posture where `config.json` sets them — including a Guard that is off. Either way an agent cannot quietly loosen the pinned keys afterwards.

Running `protect` again over a verified lock is a replacement, and it can only keep or tighten what is pinned. A bare re-run carries the existing lock's verified reviewed-script pins (path and sha256) forward unchanged, without rehashing any file; its other keys are rebuilt from the safe posture. `--from-config` instead takes reviewed-script pins from `config.json`. Either way the replacement is refused, and nothing is written, if it would drop an existing pin, add a pin the old lock did not hold, or loosen any other pinned key (`--dry-run` shows each refusal). There is no `unprotect` command. Recovery is a human at a root shell — [runbook](design/2026-09-16-501-policy-lock.md).

<a id="dashboard-recall-and-cloud"></a>

## Dashboard, recall, and Cloud

Local UI (5.6+): **Home · Needs you · Memory · Protection · Settings**. The Skill & package scanner (formerly X-Ray) is a Protection tab. Memory has Search & browse / Map / Recall / Needs a check / Timeline / Replay / Files. Prompt-time recall into Claude Code needs two things: the Claude Code `UserPromptSubmit` hook, which `shieldcortex setup` adds once you agree to wire Claude Code (or `shieldcortex install`), and `proactiveRecall: true` in `~/.shieldcortex/config.json`. A fresh global, non-CI `npm install -g` with no config file writes one with `proactiveRecall: true` when that write succeeds; local and CI installs do not, an existing config is never changed, and when the key is not set, recall is off. The npm install does not wire Claude Code's `UserPromptSubmit` hook; npm's postinstall can still refresh an existing OpenClaw integration (see [Updating by hand](#updating-by-hand)). Turn it off under Settings → Integrations or with `shieldcortex config --proactive-recall false`.

Two different apps.

- **Local** (`shieldcortex dashboard`) — the npm package UI above. Runs on your machine. The Skill & package scanner (formerly X-Ray) lives here, under Protection.
- **Cloud** — fleet view: Shield, Capture, Recall, Library, Graph, Replay, Review, Quarantine, Dome, Devices, Keys. Default chrome is glass (Shield), not the CIC terminal. Cloud does not ship X-Ray.

Free cloud: 500 scans/month, 7-day retention, 1 member. Enterprise (fleets, SSO, full replica): sales@drakonsystems.com.

<a id="connect-a-box"></a>

### Connect a box

```bash
shieldcortex config --cloud-api-key <key>
shieldcortex config --cloud-enable
shieldcortex service install --headless   # always-on servers
```

On a Linux host without systemd user services (no `systemctl`, or no user bus), `service install --headless` writes the unit but exits non-zero with `Failed to enable service`; run `shieldcortex worker` in the foreground there instead.

<a id="recall-lanes"></a>

### Recall lanes and the PERSONAL tier

Prompt-time recall is scoped by **lane** as well as project, because on a single-workspace box the owner's chat, cron jobs and liveness probes all share one project key. The `UserPromptSubmit` hook decides the lane for each turn from markers that OpenClaw's own prompt builders write (`[cron:…]`, `[Subagent Task]`, `Automated liveness check`, heartbeat prompts) or from an operator pin:

| Lane | Default recall |
|---|---|
| `interactive` | everything (unchanged) |
| `cron` | categories `error`, `pattern`, `decision` |
| `subagent` | categories `error`, `pattern`, `decision` |
| `automation` | none |

Change the categories, or opt `automation` in, with `recallLanes` in `~/.shieldcortex/config.json`, e.g. `"recallLanes": { "automation": { "recall": true } }`. One rule is not configurable: a lane other than `interactive` only ever receives rows labelled `PUBLIC`. Unlabelled rows count as `INTERNAL` and are withheld, and so is any label that is not exactly `PUBLIC` after trimming and ASCII upper-casing (a look-alike such as `publıc` is an unknown label and stays withheld). Withheld rows still appear in the recall log (`~/.shieldcortex/recall-log/`) with a `lane_policy:*` drop reason; the log also records `lane` and `laneSignal` for every turn.

**PERSONAL** is a sensitivity tier between `INTERNAL` and `CONFIDENTIAL` for private-life notes (a family trip, a surprise party, "don't let her know"). New writes are classified automatically. The owner's own interactive recall still sees PERSONAL rows; automated lanes never do. A PERSONAL row that also names an identifier (an email, a tax reference, a salary) is raised to `CONFIDENTIAL` like any other row.

**What lanes do not cover.** Lanes apply only to prompt-time recall in the `UserPromptSubmit` hook, and only to turns that hook detects from a marker or reads from a valid pin; an unmarked, unpinned turn from another scheduler is `interactive`. The stored label is what keeps a private note out: a note the classifier missed and labelled `PUBLIC` can still reach a non-interactive lane. SessionStart context, MCP tool reads (`recall`, `get_context` and the rest) and dashboard previews are not lane-scoped.

#### Pinning a lane: `SHIELDCORTEX_RECALL_LANE`

A job started by something other than OpenClaw (a systemd timer, crontab, CI) writes no marker, so its turns look interactive and get the owner's full recall. Set the pin in that job's environment:

```bash
SHIELDCORTEX_RECALL_LANE=cron       # or automation, subagent, interactive
```

- Valid values: `interactive`, `cron`, `automation`, `subagent` (case and surrounding spaces are ignored). A valid pin wins over any marker in the prompt.
- Unset or blank: no pin; the lane comes from prompt markers, and an unmarked turn is `interactive`.
- **Any other value fails safe:** the turn is treated as `automation` (no recall unless you opted `automation` in, and then PUBLIC rows only). The recall log shows `laneSignal: "env:SHIELDCORTEX_RECALL_LANE:invalid"`, and `shieldcortex doctor` prints a WARN on its **Recall lane** row naming the bad value.

#### Doctor: Recall repetition

`shieldcortex doctor` reads the last few recall-log entries and warns on its **Recall repetition** row when the newest 4 `interactive` runs all returned the same top-k candidate set (at least 3 candidates). That was the sign of #717, where the recall query was built from the OpenClaw envelope instead of your words. The check only reads. It prints counts, never prompts, titles, ids or hashes. It skips cron, automation, subagent and unlabelled runs, and it treats 4 identical prompt hashes as one prompt asked 4 times, which does not warn.

The warning is repetition evidence, not a proven root cause: asking about the same topic repeatedly, or an unmarked scheduled job recalling as `interactive`, does the same. It does not ask you to change any setting. If the log is missing, too short, has a gap with older entries behind it, or is unreadable, corrupt or oversized, the row is INFO "not checked" and never a pass.

<a id="reclassify"></a>

#### Backfilling labels: `shieldcortex memories reclassify`

The classifier only labels new writes, so rows stored before the PERSONAL tier keep the label that let them into automated lanes. `reclassify` re-runs the current classifier over stored rows and **raises** labels that are now too low. It never lowers a label, and it never touches a row whose label is outside the ladder (`PUBLIC` · `INTERNAL` · `PERSONAL` · `CONFIDENTIAL` · `RESTRICTED` · `SECRET`), including non-ASCII look-alikes.

```bash
shieldcortex memories reclassify --project my-project            # dry run (default)
shieldcortex memories reclassify --project my-project --execute  # apply
```

1. **Dry run first.** It prints how many rows were scanned, how many it would raise, the from→to transitions, the classifier labels behind the raises, how many were skipped for an unknown label, and the ids. It lists ids and labels only, never titles or content. If one label accounts for most of the raises, check a few of those rows before applying: that is the usual sign of false positives.
2. **`--execute`** re-plans and writes. Each raise is a compare-and-update: it only lands if the row still has the label, title, content and project the plan saw. The output reports:
   - **Applied**: raises written.
   - **Stale**: rows that changed between plan and write (relabelled, edited, moved to another project, deleted). They are left exactly as the other writer left them, with their ids listed. Re-run to re-plan them.
   - **Skipped (unknown label, never touched)**: rows outside the ladder.

Omit `--project` to scan every project. `--dry-run` and `--execute` cannot be combined.

<a id="claude-code-hook-fallback"></a>

## Claude Code hook fallback

For Claude Code PreToolUse, when the hook script, or a helper it imports at startup, fails to load, or the hook exits with an error, the `shieldcortex hook pre-tool` launcher still gives recognised catastrophic commands a specific denial through a bounded fallback scan, even with the guard off. That holds on every Claude Code build. The patterns are blunt text matches, so while the hook is broken they also stop routine recursive force-deletes, such as clearing a build folder. With the guard on, a request the hook cannot parse is denied.

Every other case depends on the Claude Code version. Setup writes `onFailure: "block"` on the PreToolUse entry. On Claude Code 2.1.295 and later (per the Claude Code changelog), when the effective synchronous hook fails, that makes Claude Code block the call, even with the guard off: the other calls in the cases above, and every call while the hook cannot start or answer at all (for example when the `shieldcortex` command does not resolve). Those get a generic block, not a specific denial. Fail-closed is not supported on older builds; upgrade Claude Code.

To recover:

- Fix the install. `shieldcortex doctor` names the problem and the repair.
- To opt down for good, set the entry's `onFailure` to `"continue"` by hand. Setup, `update` and `repair` keep that choice.
- `actionGuard.enabled:false` turns the guard off while the hook can still start, unless a policy lock pins it on. It does not help while the hook cannot start.
- Do not delete the entry: while another ShieldCortex hook remains in the file, `update` and `repair` add it back.

## Doctor and the host table

`shieldcortex doctor` prints the same host table — `memory + tool gate` or `memory only — not a gate` per host. It shows the live Guard posture for Claude Code and OpenClaw; for Hermes the host-table row only reports whether the plugin copy is present. Separate info-only runtime-posture rows (5.5+, see `shieldcortex policy-evidence`) report what each runtime's own self-report says, Hermes included. It will not print “protected” for a host that cannot deny.

Bare `setup` (alias `quickstart`) prints one host table and asks before wiring; `setup <host>` wires that host without asking. Claude Code and OpenClaw get hooks that can **deny**. Hermes gets the plugin copy, which gates tool calls once you run `hermes plugins enable shieldcortex` with the local API up. Codex / Cursor / VS Code get an MCP memory server — a scanner the model may call, not a tool gate.

| Host | Memory scan | Tool gate |
|---|---|---|
| Claude Code | yes | bound (PreToolUse) |
| OpenClaw | yes | bound (`before_tool_call`) |
| Hermes | via local API | bound (`pre_tool_call`) |
| Codex / Cursor / Copilot / MCP | if the agent calls the tools | **unbound** |
| LangChain / Python SDK | if you call `scan` / `save` | **unbound** |

## Integrations

| Platform | Command | Bound? |
|---|---|---|
| Claude Code | `shieldcortex setup` | tool gate |
| OpenClaw | `shieldcortex setup` / plugin `@drakon-systems/shieldcortex-realtime` | tool gate |
| Hermes | `shieldcortex hermes install` + `hermes plugins enable shieldcortex` | tool gate (needs the local API) |
| Codex / VS Code / Cursor | `shieldcortex setup` | MCP only |
| JS | `import … from 'shieldcortex'` | ESM only |
| Python | `pip install shieldcortex` | Cloud `scan()` |

### ESM only

`shieldcortex` ships as ESM only (`"type": "module"`, no CommonJS build). Every entry point works with:

```js
import { runDefencePipeline } from 'shieldcortex';
const shieldcortex = await import('shieldcortex');
```

A bare `require('shieldcortex')` fails on purpose with a fix in the error ([#134](https://github.com/Drakon-Systems-Ltd/ShieldCortex/issues/134)).

## CLI

```bash
shieldcortex setup
shieldcortex doctor
shieldcortex update
shieldcortex dashboard
shieldcortex scan "text"
shieldcortex env scan <url>
shieldcortex xray <path>
shieldcortex ledger verify
shieldcortex guard readiness
shieldcortex protect
shieldcortex config --policy-status
```

`shieldcortex --help` is the live list. Config lives in `~/.shieldcortex/config.json` — use `shieldcortex config`. Do not hand-edit signed Guard flags.
