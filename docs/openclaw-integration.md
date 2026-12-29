# OpenClaw Integration

ShieldCortex integrates with [OpenClaw](https://openclaw.dev) in complement mode by default:
- Real-time defence scanning is on — but on the conversation path it is
  **observe-only by default**, and it runs at all only where the operator has
  granted the plugin conversation access on that host
- The before-tool-call Action Guard is **off** unless you enable it
  (`shieldcortex config --action-guard-enable`); once on, catastrophic
  operations are blocked and dangerous operations are enforced by default
- Automatic memory writes (`openclawAutoMemory`) are off when the key is not
  set, but a fresh global, non-CI npm install writes it as `true` (see
  [Default behavior](#default-behavior-safe-complement-mode))

Context recall at session start is handled by OpenClaw's native Memory Search —
ShieldCortex stopped injecting bootstrap context in v2026.2.26 (it duplicated
what OpenClaw already recalls and ate context window).

This lets OpenClaw keep its native memory behavior while ShieldCortex adds security, auditability, and lower-noise memory extraction when enabled.

## Install

### Native OpenClaw install (preferred)

```bash
openclaw skills install shieldcortex
openclaw plugins install --force npm:@drakon-systems/shieldcortex-realtime@latest
openclaw gateway restart
```

This uses OpenClaw's native npm hook-pack and plugin-pack install flow. The
hook comes from `shieldcortex`; the real-time plugin comes from the standalone
`@drakon-systems/shieldcortex-realtime` package. Keep the `npm:` prefix: from
OpenClaw 2026.11.5 a spec without it installs from ClawHub, whose copy of the
plugin is old. `--force` confirms the npm source when there is no terminal to
ask. OpenClaw releases before 2026.4.26 do not know `npm:`; drop the prefix
there.

### ShieldCortex wrapper (compatibility path)

```bash
npm install -g shieldcortex
shieldcortex openclaw install
openclaw gateway restart
```

The wrapper also migrates older hook installs out of
`~/.openclaw/hooks/internal/cortex-memory` and removes duplicate legacy copies.

If the wrapper install fails with `permission denied`, use one of these:

```bash
sudo "$(command -v shieldcortex)" openclaw install
```

Or fix ownership so future installs work without `sudo`:

```bash
sudo chown -R "$USER":"$USER" ~/.openclaw ~/.claude
shieldcortex openclaw install
```

Check status:

```bash
shieldcortex openclaw status
```

## What gets installed

The native OpenClaw commands above install both components separately. Existing
wrapper-based installs can keep using `shieldcortex openclaw install`. The
wrapper also installs both components:

1. `cortex-memory` hook
- Path: `~/.openclaw/hooks/cortex-memory/`
- Handles lifecycle wiring on `agent:bootstrap` (security-warning handoff — no
  system-prompt injection since v2026.2.26) and, when `openclawAutoMemory` is
  `true`, session-end capture on `/new` and `/stop`
- Its keyword-trigger saves and per-message proactive recall are dormant: the
  hook's `events` list (`command:new`, `command:stop`, `agent:bootstrap`) has no
  `message` key, so core OpenClaw 2026.9.6 never routes those paths to it

2. `shieldcortex-realtime` plugin
- Native `openclaw plugins install` puts it in OpenClaw's managed npm project
  tree (`~/.openclaw/npm/projects/…/node_modules/@drakon-systems/shieldcortex-realtime`,
  registered in `plugins/installs.json`); the wrapper's compatibility path
  copies it to `~/.openclaw/extensions/shieldcortex-realtime/`. Both are
  first-class installs: `shieldcortex doctor` recognises an extensions copy
  (`index.js` + `openclaw.plugin.json` present) as installed, and an empty or
  half-copied directory as not installed
- Hooks into `llm_input`, `llm_output`, `before_agent_run`, `before_tool_call`, and `session_end`
- The conversation hooks are refused by OpenClaw unless the operator grants
  conversation access on that box. `llm_input` and `llm_output` are gated that
  way on every build; `before_agent_run` joins them in 2026.5.9-beta.1, the same
  build that first declares the gate — see
  [Conversation firewall](../plugins/openclaw/README.md#conversation-firewall)

## Install-time refresh (postinstall)

Installing or updating the `shieldcortex` package globally runs
`scripts/postinstall.mjs`, and that script can write into `~/.openclaw`. It is
worth knowing before you update a box that runs OpenClaw:

- It only **refreshes an integration that is already there**, and it looks in
  exactly two places: `~/.openclaw/hooks/cortex-memory` (the hook) and
  `~/.openclaw/extensions/shieldcortex-realtime` (a file-copied plugin). If
  `~/.openclaw` exists and either is on disk, it spawns `shieldcortex openclaw
  install` (or, for a plugin with no hook, re-copies the plugin files) so the
  file-copied hook and plugin do not go stale behind the new package version.
  It does not read OpenClaw's managed plugin registry, so a plugin installed
  only through `openclaw plugins install` (with no hook) does not trigger this
  refresh; update that one with `shieldcortex update` or the forced `npm:`
  install in [Updating the plugin](#updating-the-plugin) — not `openclaw
  plugins update`, which follows the source the plugin was first installed
  from. The rule for those two paths:
  hook and plugin present → full installer; hook only → full installer; plugin
  only → in-place copy of the plugin files, falling back to the full installer
  if that copy fails (which can add the hook that was not there before). That installer is
  the **full installer**, not a file copy: it snapshots and edits the OpenClaw
  configuration to register the plugin and, by default, restarts the OpenClaw
  gateway — so a package update can briefly interrupt a running gateway. The
  restart follows the [gateway restart consent](#gateway-restart-consent) rules
  below: it happens in a terminal, or headless with
  `SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1`, and never with
  `SHIELDCORTEX_SKIP_GATEWAY_RESTART=1`.
- It never wires OpenClaw for the first time. OpenClaw present but no earlier
  ShieldCortex hook or plugin means nothing under `~/.openclaw` is touched; run
  the install commands above yourself.
- It does nothing to OpenClaw for local (non-global) installs, when `CI=true`
  or `CONTINUOUS_INTEGRATION=true`, or inside Docker/containers (it prints the
  manual command instead).
- It does nothing to OpenClaw when `shieldcortex update` runs the package
  install. `update` sets `SHIELDCORTEX_SKIP_AUTO_OPENCLAW=1` on that one npm
  child (never in your shell) and then refreshes the plugin, skill and hook
  itself, so one `update` run installs the plugin once.
- A failed refresh is non-fatal and prints the manual command.
- Separately from OpenClaw, on macOS it restarts a ShieldCortex dashboard
  service that is still serving the previous build.
- Also separately from OpenClaw, a global, non-CI install on a machine with no
  `~/.shieldcortex/config.json` tries to **create one**; when that write
  succeeds, `openclawAutoMemory: true` and `proactiveRecall: true` are saved.
  If the write fails, the two defaults are not saved and the install continues
  without them. An existing config file is never overwritten. The file does not
  install the OpenClaw hook or plugin and does not turn on the Action Guard.
  This write is not part of the OpenClaw refresh, so it still happens with `SHIELDCORTEX_SKIP_AUTO_OPENCLAW=1`
  and inside Docker. It is skipped for local (non-global) installs, when
  `CI=true` or `CONTINUOUS_INTEGRATION=true`, and whenever the install script
  does not run at all (for example with `--ignore-scripts`).

To update the package without touching OpenClaw at all (no configuration edit,
no gateway restart), set `SHIELDCORTEX_SKIP_AUTO_OPENCLAW=1` for the install, then refresh when you are
ready with `shieldcortex openclaw install`. npm's `--ignore-scripts` also skips
it, but that skips the native-module check too — prefer the variable.

## Updating the plugin

`shieldcortex update` refreshes an OpenClaw integration that is already on the
box. The [updating guide](UPDATING.md#updating) is the operator summary;
this page is what each step does.

- **Plugin** — `openclaw plugins install --force npm:@drakon-systems/shieldcortex-realtime@<version>`,
  where `<version>` is the ShieldCortex version just installed (the plugin
  ships in lockstep). `npm:` and the exact version keep OpenClaw 2026.11.5 and
  later from installing the old ClawHub copy instead; an OpenClaw that predates
  `npm:` is retried once without it. If npm updated a different ShieldCortex
  install than the one running `update` (a project-local or `npx` copy, or a
  second global prefix), this process's version is not the core npm just
  installed: the plugin step changes nothing, the protection check is
  skipped, and `update` exits 1 — run `shieldcortex update` again with the
  updated install first on `PATH` (`npm prefix -g` names its prefix). The forced form is deliberate: it replaces a registration pinned to an older
  version or left half-installed, where a bare update would stay on the pin or
  refuse. It runs under the `~/.openclaw` update lock (below). A plugin install
  that did not land is reported as unfinished with that exact command as the
  re-run, and `update` exits 1; a slow install whose end state is verified is
  not a failure.
- **Skill** — an installed `shieldcortex` skill is reinstalled through
  OpenClaw's own `skills install`.
- **Hook** — a stale file-copied `cortex-memory` hook is re-copied, under the
  same lock. The gateway is a long-lived process, so the refreshed files do
  nothing until it restarts; this step does not restart it.
- **Protection check** — the plugin registration is reconciled and the gateway
  reloaded, under the consent rules below.

### Updating by hand

```bash
openclaw plugins install --force npm:@drakon-systems/shieldcortex-realtime@latest
openclaw gateway restart   # if the hook was refreshed too
```

Use this rather than `openclaw plugins update`. OpenClaw updates a plugin from
the source it was first installed from, so a copy that came from ClawHub keeps
following ClawHub's old listing, and a pinned install stays on its pin. The
forced `npm:` install replaces either and records npm `@latest` for later
updates. It is the same form `shieldcortex update` uses (with the exact version
instead of `@latest`). `shieldcortex openclaw install` does plugin, hook and
restart in one go; `--no-gateway-restart` skips the restart.

### What the automatic plugin installs replace

`shieldcortex update`, `shieldcortex openclaw install` (including the run
npm's postinstall starts, see above), `shieldcortex openclaw repair` and
`shieldcortex repair` all install the plugin the same way:
`openclaw plugins install --force npm:@drakon-systems/shieldcortex-realtime@<version>`,
where `<version>` is exactly this CLI's version.

- **What they replace.** `--force` replaces an existing npm or ClawHub install
  of the plugin that is on the CLI's version or older. That includes a copy
  you pinned to an older version yourself.
- **What they leave alone.** A linked or local-path install, an install
  newer than the CLI, and an install whose link status or selected copy
  cannot be read. A record naming a copy that is no longer on disk (deleted by
  hand, a half-finished uninstall, a cleaned-out npm project) is not "cannot
  be read": there is nothing to keep, so the install runs. "Newer" is judged on the copy OpenClaw selected (see "What
  counts as done" below), not on the highest version on disk, and on every
  copy the command is about to delete (`update`'s removal of a legacy
  `~/.openclaw/extensions` copy, the duplicates a repair removes): a newer or
  unreadable one stops the replacement and nothing is deleted. A
  link is recognised by what is at the path, not by its name: a
  `plugins.load.paths` entry whose `package.json` is
  `@drakon-systems/shieldcortex-realtime` or whose `openclaw.plugin.json` id is
  `shieldcortex-realtime` (so a link to a checkout's `plugins/openclaw` counts),
  or an install record with `source: "path"` in `openclaw.json`,
  `plugins/installs.json` or OpenClaw's SQLite install index. If one of those
  files exists but cannot be read (including an `openclaw.json` written as
  JSON5, which this check does not parse), the answer is "could not tell", and
  nothing is replaced. In all of these cases they print the install command
  instead. A kept install only counts as done when the selected copy is
  exactly the CLI's version and nothing about it was unknown; otherwise
  `shieldcortex update` reports the step unfinished and `shieldcortex
  openclaw install` says the plugin was not installed. Both exit 1, including
  `openclaw install --no-gateway-restart`.
- **When they install nothing.** If the CLI cannot read its own exact
  version, nothing is installed — no package, no `--link`, no local copy.
  `shieldcortex update` and the duplicate repair in `shieldcortex openclaw
  repair` also ask npm (`npm view <package>@<version> version --json`, which
  must exit 0 and answer exactly that version) before they delete or replace
  anything. The release publishes the CLI before the plugin, so for a few
  minutes after a release the plugin version may not be on npm yet. In each
  case the step is reported unfinished (exit 1) with the command to run.
- **Duplicate repair.** `shieldcortex openclaw repair` runs those checks
  before it deletes anything, including a leftover copy in
  `~/.openclaw/extensions`. It deletes a duplicate only when OpenClaw's own
  records name a different copy as the one it loads. Otherwise it reports,
  changes nothing and exits 1. When it only removed leftovers (no reinstall),
  it says "Repair complete" only if every removal worked and the copy
  OpenClaw selects is exactly the CLI's version; otherwise it prints the
  install command and exits 1. A managed-pin heal that does not finish also
  makes the repair exit 1.
- **What counts as done.** Only the copy OpenClaw selected, at exactly the
  CLI's version. The selected copy is the one OpenClaw's SQLite install index
  names (its plugin entry and its install record, which must agree), else the
  `plugins/installs.json` record on OpenClaw releases without the index, else
  a linked or `~/.openclaw/extensions` copy that OpenClaw finds by itself. It
  is not the highest version found on disk: a leftover copy at the right
  version does not count. Neither does a copy whose install record says it
  came from anywhere but npm (or a local path, for a linked install), at any
  version, nor a record whose copy is not on disk. The same check decides
  after an install that exited non-zero or timed out: what
  `openclaw plugins list` reports is OpenClaw's index, not proof. An older or
  newer version, or a selected copy that cannot be told, is reported with the
  command to run, and `shieldcortex update` exits 1.
- **Older OpenClaw.** OpenClaw before 2026.4.26 does not accept `npm:`. The
  install is retried with the plain package name at the same exact version
  only when OpenClaw exited normally with an error and every line it wrote to
  stderr is that refusal (`unsupported npm spec: protocol specs are not
  allowed`, and the `Also not a valid hook pack:` line it adds), and its
  stdout is empty or the single `Downloading npm:@drakon-systems/shieldcortex-realtime@<version>…`
  line those OpenClaw releases log on that path. Any other line on either
  stream, a timeout or a killed process means no retry. The retry happens at
  most once per command run (not once per step), and no `clawhub:` spec is
  ever used. Those OpenClaw releases try the plain name on ClawHub before npm,
  though, so if ClawHub carries that exact version the retry installs
  ClawHub's copy and records it as such. That is never reported as done: the
  step is unfinished (exit 1) and says to upgrade OpenClaw to 2026.4.26 or
  later, then run the `npm:` command.
- **Development installs (`shieldcortex openclaw install` only).** When the
  npm package cannot be installed on this machine, the installer has two
  fallbacks meant for development and offline machines: `openclaw plugins
  install --link` to the `plugins/openclaw` directory of the installed
  ShieldCortex package, then a copy into
  `~/.openclaw/extensions/shieldcortex-realtime`. They run only when there is
  no `openclaw` to ask, or the npm attempt failed because the package could
  not be reached here (offline, DNS, not on npm, or an OpenClaw older than
  `npm:`). They never run after the npm attempt hit an integrity, trust,
  provenance, policy, consent or OpenClaw config refusal, a timeout, or a
  failure the installer does not recognise. The local copy also does not run
  when the `--link` attempt itself was refused for one of those reasons, timed
  out or was killed. Both are checked against the CLI's version
  like any other install, and a mismatch exits 1.

### Gateway restart consent

Every OpenClaw gateway restart ShieldCortex performs — `update`'s protection
check, `shieldcortex openclaw install`, and the installer npm's postinstall
spawns — goes through one helper, which decides in this order:

| Condition | Effect |
|---|---|
| `SHIELDCORTEX_SKIP_GATEWAY_RESTART=1` | No restart, terminal or not. Checked first; wins over everything below. |
| stdin is a terminal | Restart allowed without a prompt. |
| `SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1` | Restart allowed headless (cron, CI, an agent). |
| none of the above | The restart is skipped and the output says so; restart by hand. |

`update`'s protection check has one more gate in front of the restart:
applying the reconcile plan at all needs a terminal or
`SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1`. So a headless `update` needs both
`SHIELDCORTEX_ALLOW_GATEWAY_RECONCILE=1` and `SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1`
to fix and reload; with only the first it fixes and leaves the reload to you;
with only the second it computes the plan and applies nothing. `shieldcortex
openclaw install` has no reconcile gate: `SHIELDCORTEX_ALLOW_GATEWAY_RESTART=1`
alone lets a headless install restart. `SHIELDCORTEX_SKIP_AUTO_OPENCLAW=1` is
different again: it stops npm's postinstall from touching `~/.openclaw` at all.

The macOS dashboard restart described under install-time refresh is a different
service (`com.shieldcortex.dashboard`, not the OpenClaw gateway) and is not
governed by these variables.

### The update lock

The plugin-install, wrapper-install and hook-refresh steps of `shieldcortex
update` and `shieldcortex openclaw install` take
`~/.openclaw/.shieldcortex-update.lock` first; `~/.hermes` has its own for the
Hermes plugin copy. Not every write is covered: npm postinstall's in-place
plugin copy does not take the lock, and `update` releases it before its later
OpenClaw protection check, which can restore the plugin registration or prune
directories. A second locking writer that
finds the lock held does not wait and does not take it over: `update` reports
that step as skipped and unfinished, names the re-run command, and exits 1.
Normal owners release the lock when they finish, but an abandoned lock is never
reclaimed automatically — a lock whose owner died looks the same as
one whose owner is mid-write, and a process that deletes locks by age can delete
a live one. If an interrupted run has left one behind, remove it yourself only
after confirming no `shieldcortex update` or `openclaw install` is running, then
re-run.

## Default behavior (safe complement mode)

Enabled by default:
- `llm_input` scanning: real-time threat detection + audit logging. This hook is
  **observation only** — it cannot stop a turn. The conversation firewall's
  enforcement point is `before_agent_run`, and its posture defaults to
  `observe`: detections are audited and sent to the operator, turns are not
  blocked until you set `interceptor.conversation.posture: "enforce"`.
  `interceptor.conversation.posture: "off"` disables **both** hooks: no scan, no
  audit row, no cloud forwarding. Neither hook's audit rows contain prompt text —
  they record a length and a content digest only
- `agent:bootstrap` lifecycle wiring: security-warning file handoff only — no context injection (removed v2026.2.26; OpenClaw's native Memory Search recalls context at session start)

Off unless `actionGuard.enabled` is `true`:
- `before_tool_call` Action Guard. The fresh-install defaults below do not turn it on.
  Enable it with `shieldcortex config --action-guard-enable` (a bare
  `shieldcortex protect` also turns it on); while it is on, catastrophic
  operations are blocked and dangerous operations are enforced (see the
  [plugin README](../plugins/openclaw/README.md) for `actionGuard` opt-down and allowlisting)

Off unless `openclawAutoMemory` is `true`:
- Auto-extract on `/new` and `/stop`. `/clear` and `/exit` are not core
  OpenClaw 2026.9.6 hook events and are not in the hook's `events` list, so the
  hook does not capture on them. On `/stop`, core OpenClaw does not show the
  hook's "Saved N memories" note
- `llm_output` auto-memory extraction

When the key is not set, both stay off. This avoids duplicate/noisy writes for users who already rely on OpenClaw memory or another primary memory store.

A fresh global, non-CI npm install sets it, though: on a machine with no
`~/.shieldcortex/config.json`, postinstall creates that file with
`openclawAutoMemory: true` (and `proactiveRecall: true`), so auto-memory is
**on** for that install. An existing config file is never changed, so an upgrade
keeps your current values and a config without the key stays off. See
[Install-time refresh](#install-time-refresh-postinstall) above; to turn it off,
run `shieldcortex config --openclaw-auto-memory false`. The config file only
sets the switch: it does not install the OpenClaw hook or plugin, which still
have to be installed (see [Install](#install)) before anything is extracted.

## Enable optional auto-memory

CLI:

```bash
shieldcortex config --openclaw-auto-memory true
```

Disable:

```bash
shieldcortex config --openclaw-auto-memory false
```

Dashboard:
- Start dashboard with `shieldcortex --dashboard`
- Open `Shield Overview -> OpenClaw Memory`
- Toggle auto-memory and dedupe settings

Config file (`~/.shieldcortex/config.json`):

```json
{
  "openclawAutoMemory": true,
  "openclawAutoMemoryDedupe": true,
  "openclawAutoMemoryNoveltyThreshold": 0.88,
  "openclawAutoMemoryMaxRecent": 300
}
```

Tuning bounds:
- `openclawAutoMemoryNoveltyThreshold`: `0.6` to `0.99`
- `openclawAutoMemoryMaxRecent`: `50` to `1000`

## Security and audit

All memory writes routed through ShieldCortex are scanned by the defence pipeline and recorded in audit logs. Threat detections from the real-time plugin can also sync to cloud when configured.

### Recalled memory is framed as data — guidance, not enforcement

The recall surfaces wrap stored memory in one untrusted-data frame before a model sees it: an opening line, a notice that imperative text inside is data and not an instruction, and a closing line carrying a per-emission random id that stored text cannot predict (#507, #535). The surfaces that carry the frame today are:

- the MCP tools `recall`, `get_memory`, `get_related`, `get_context` (prose output; `format: "raw"` is a JSON document that carries the same notice and frame id as fields), `start_session`, `remember` (success), `forget` (when it lists titles), consolidation previews that list titles, contradiction listings, `quarantine_review` list, and `scan_memories` findings;
- JSON emitters `export_memories` and graph query/entities/explain success payloads, which carry `untrusted_data_notice` / `frame_id` as the first keys so the document still parses;
- the MCP resources `memory://context` and `memory://important`;
- proactive recall on a `message` event in the bundled OpenClaw hook. That code frames its output, but it is dormant: the hook does not subscribe `message` events, so core OpenClaw 2026.9.6 never calls it;
- the Claude Code hooks and the LangChain adapter.

Empty and error results with no stored text stay unframed.

Be clear about what that is. The frame tells the model who is speaking; it does not stop the model reading the text, and it does not make a hostile memory safe. It is advice to the model, and a model can ignore advice. The controls that actually withhold or block content are the write-time defence pipeline (a memory that scans as an injection is blocked or quarantined according to policy, never recalled) and the recall filter that drops a poisoned row before it is emitted. Treat the frame as the last line, not the first.

### PII redaction on the hook write path

Hook-captured memories go through the same write-time PII redactor as every other write: UK NI numbers, US SSNs, labelled tax ids and salary figures are stored as `[REDACTED:<kind>]`.

The same redactor also runs on **session events**: every `session_events` row the hooks write (prompt-recall, session-end, pre-compact; single and batch) is redacted at the persistence boundary in `scripts/lib/session-capture.mjs`, exactly as memory rows are.

Both hook write paths load that redactor from the installed package's compiled `dist`. If the redactor alone is missing or stale (for example straight after an upgrade), the hook **still stores the memory or event, unredacted, at CONFIDENTIAL or above** and says so on stderr: `PII redactor unavailable — storing unredacted at raised sensitivity`. Session events print that notice once per hook process; memory capture prints it once per candidate. An event already labelled RESTRICTED (or SECRET) keeps that label as written; it is never downgraded.

This fail-safe covers a missing redactor only. If any *required* defence module in `dist` is missing — the pipeline, database init or disposition module; one is enough, it does not take all three — hook memory capture is dropped and audited as `defence_pipeline_unavailable`, as it was before this change; session events are still written. This is deliberate — a packaging fault must not stop a host remembering — but it is a fail-safe, not a fail-closed redaction guarantee: raw identifiers can be stored until `dist` is fresh. Run `shieldcortex doctor` after every upgrade to confirm it is.

Hook memories that redact to the same text (two people's NI numbers) are deduplicated by a bounded rule, not by similarity: a redacted candidate is skipped when the project already holds a row with the identical redacted title and content created in the last 24 hours, or already holds 3 such rows of any age. So a hook that re-extracts the same memory every turn stores it once, two people's records captured more than 24 hours apart are both kept (up to 3), and two distinct records that redact identically within 24 hours of each other collapse to one.

Known limits: an unlabelled lowercase or lowercase-suffixed NI number (`ab123456c`, `AB123456a`) and an unlabelled undashed SSN (`078051120`) are not redacted — without a label they are indistinguishable from hex digests and ids; all three are redacted when labelled ("NI number …", "SSN …"). Names and postal addresses are not detected.

Optional cloud config example:

```json
{
  "cloudApiKey": "sc_...",
  "cloudBaseUrl": "https://api.shieldcortex.ai",
  "cloudEnabled": true
}
```

### Approval-timeout report at session end (#673, partial)

When an OpenClaw session ends, ShieldCortex reads that session's local guard
index (`~/.shieldcortex/audit/session-guard/<sc-…>.jsonl`, the last 1 MiB /
5,000 lines at most) and, if it holds recorded `card_timeout` outcomes, sends
**one** report-only message to the configured
`interceptor.actionGuard.notify.webhookUrl`. It lists up to 10 calls (generic
tool name, tier, the plain-English reason) and counts the rest as "+K more
recorded in this scan".

What it is not:

- **Not an approval.** It has no approve/deny controls and grants nothing. The
  approval request, its timeout and every decision path are unchanged.
- **Not fewer cards.** The initial approval cards and any host "expired"
  messages are sent exactly as before. This report is added at session end;
  it does not replace them.
- **Not a blocked/skipped claim.** No OpenClaw version is yet verified by a
  pinned host-contract test, so every entry says ShieldCortex has not verified
  whether that OpenClaw version blocked the call.
- **Not a complete count.** Counts are what the local index recorded; a
  partly unreadable index is reported as "at least N".
- **Not delivery to a person.** "Delivered" in the local receipt row means the
  webhook answered 2xx. There is no retry, no failover and no gateway/chat
  adapter for this report. With no webhook (or notify disabled) the report is
  kept local only.
- **Per host session, once in the scanned window.** Several runs that reuse one
  session id are one report while the earlier digest row is still inside the
  last 1 MiB / 5,000-line scan; a reused id whose earlier digest has aged out
  of that window can get another. A session with no `session_end`, or with
  conflicting session ids, gets none.

The index gains content-free `recordKind: "digest"` rows (`local_only`,
`attempt`, `receipt`), mirrored to `realtime-*.jsonl`; the session summary,
the stop hook and readiness evidence ignore them.

## Shared database

Memories are stored in `~/.shieldcortex/memories.db` and shared across ShieldCortex integrations (including Claude Code + OpenClaw when both use ShieldCortex memory tools).

## Troubleshooting

OpenClaw not detected:

```bash
which openclaw
```

Hook/plugin not active after install:
1. Run `shieldcortex openclaw status`
2. Restart OpenClaw gateway
3. Reinstall with `openclaw skills install shieldcortex` and `openclaw plugins install --force npm:@drakon-systems/shieldcortex-realtime@latest`
4. If `status` shows a legacy `internal/cortex-memory` path, rerun `shieldcortex openclaw install` once to migrate and clean up duplicates

Permission denied during install:
1. Check where the binary lives with `command -v shieldcortex`
2. Run `sudo "$(command -v shieldcortex)" openclaw install`
3. Or fix directory ownership with `sudo chown -R "$USER":"$USER" ~/.openclaw ~/.claude`

Auto-memory not saving:
1. Confirm `openclawAutoMemory` is enabled
2. Check `~/.shieldcortex/config.json` for expected values
3. Check plugin/hook logs for `shieldcortex` or `cortex-memory` messages. The
   hook and the plugin count a memory as saved only when the ShieldCortex server
   confirms it, and they log how many were saved, held for review, not saved and
   refused before sending. The plugin shows no message in the chat: it logs its
   results in the gateway log, and also writes them to the audit file when it
   can. A memory that was not saved is logged with a code, not with its title or
   text:

   | Code | Meaning |
   |------|---------|
   | `input-refused` | the server did not accept the call |
   | `paused` | saving memories is paused; resume it in the dashboard. An emergency stop that was only just set can show this code too, and Resume does not end it |
   | `emergency-stop` | the ShieldCortex emergency stop is active |
   | `rate-limited` | too many memories were sent in a short time |
   | `filtered` | the save filter does not keep this kind of text |
   | `blocked` | ShieldCortex refused the memory |
   | `timeout` | the server did not confirm the save in time |
   | `unreachable` | a program needed to reach the server did not start; check that `npx` is available |
   | `not-confirmed` | the server did not confirm the save: there was no answer, or one the hook or plugin does not know |

4. A memory that is held for review is in quarantine, not in the active memory
   store. Review it in the quarantine list in the dashboard
5. A memory counted as not saved is not sent again by itself. A later capture
   can pick up the same text. Save anything important again
6. Duplicates are skipped by the list
   `~/.shieldcortex/openclaw-saved-memories.json`, which holds only confirmed
   saves. The older `openclaw-memory-cache.json` is no longer used, and it is
   not changed or deleted. The new list starts empty, so a text that was saved
   before the upgrade can be saved once more
7. If the plugin logs `not-confirmed` for every memory, check that the plugin
   and ShieldCortex are the same version

### `doctor` and a deliberately disabled plugin

`plugins.entries["shieldcortex-realtime"].enabled: false` is a sentence an
operator typed, so `shieldcortex doctor` reports it as **⚠️ warn and exits 0**.
The line still says plainly that the host is running without the memory firewall
and the Action Guard — it simply is not called a fault, because reporting a
human's own decision back as a red ❌ is how the check that catches the *real*
failure gets ignored. A **wiped** stanza (no entry at all, which is what a bad
installer run leaves behind) is a different state and still **fails**.

For CI, the enforcement route is the flag, not the severity:

```bash
shieldcortex doctor --strict   # every ⚠️ becomes exit 1
```

Use that where "disabled anywhere in the fleet" must break the build. Plain
`shieldcortex doctor` stays green for the operator who chose it.

### Doctor severity notes (#651)

A ⚠️ is meant to mark something you can act on. One family of rows is ℹ️
instead, and so no longer fails `--strict`:

- **Hermes plugin copies / Hermes plugin** when Hermes is confirmed absent: the
  Hermes home holds none of `config.yaml`, `config.yml`, `profiles/`, `SOUL.md`
  (the markers the HOSTS table uses), has no `plugins/` directory, `HERMES_HOME`
  is unset, and the interpreter search found nothing: every venv candidate was
  missing and there is no `hermes` launcher on `PATH`. Any one of those present,
  an unreadable path (including a venv candidate or `PATH` entry that cannot be
  checked), a dangling symlink where a venv candidate or launcher would be (or
  on a directory above it), a `hermes` launcher that gives no usable interpreter (unreadable,
  `#!/usr/bin/env` shebang, missing target), or an interpreter that was found
  but failed keeps the ⚠️.

**Action guard policy lock** with no lock installed and Guard not live is still
⚠️ (`Guard is off on this host … not unprotected`, no fix command). It is not
downgraded: doctor's signed-config read returns "off" for a corrupt or
unreadable `config.json` as well as a real off, and a signed off does not prove
the OpenClaw plane is off, because the plugin's own config can enable the
guard. A live gate with no lock stays ❌.

**Action guard posture** (#922) is one row for every gate plane on the box.
The Claude Code hook is read the way the hook reads it: `config.json`
`actionGuard` (the deprecated `interceptor.actionGuard` fills gaps), then the
policy lock. The OpenClaw plugin is read the way the plugin reads it: the
`openclaw.json` plugin entry merged over that same config, then the lock; an
entry `interceptor.enabled: false` on a host with no lock, or a disabled entry,
reads as off. Hermes does not read `config.json`; its posture is
`SHIELDCORTEX_ENFORCE` in the Hermes gateway environment, so the row uses only
a current Hermes self-report (#613) and shows Hermes as unknown without one.
The row is ❌ when the hook and the plugin disagree (for example signed enforce
with an entry `enforce: false`) or when Hermes reports a looser posture than
them; Hermes reporting a tighter one (for example enforcing on a box where the
signed guard is off) is shown, not failed. When they agree, off and advisory are
⚠️ and enforce is ✅, as the old `Action guard config` row was; this row
replaces it. A ❌ names no posture command. Matching a stricter plane down
to a signed off or advisory setting would turn protection down, and matching
the signed setting up would turn a plane up; the row states both and names
neither (#1037). `shieldcortex doctor --ai` holds to the same rule: while this
row fails, or when the AI note cites it, the note never shows the model's own
words. The hypothesis line is a fixed sentence, and the suggested command is one
of `shieldcortex guard posture`, `shieldcortex guard posture --json`,
`shieldcortex doctor` or `shieldcortex doctor --verbose`; anything else is
replaced with `shieldcortex doctor --verbose`.
`shieldcortex guard posture` prints the same reading (exit 0 when the planes
agree, 4 when they disagree, `--json` for machine output) and writes nothing.
Both read files and self-reports: OpenClaw reads its entry at gateway start, so
the row describes configuration, not the running processes.

The HOSTS table header (`Guard on/off/mixed/advisory`) is configured posture,
not a check of running processes. `mixed` is exactly the `Action guard
posture` row failing. Otherwise `on` is the hook and the plugin agreeing on
enforce (with no resolved reading: at least one of the two enforcing, OpenClaw
counting only when signed `actionGuard.enabled` is `true`); `advisory` is not
on while the Claude Code hook is wired and the signed guard is on in Watch only;
`off` is none of these. The word after a host is that host's own configured gate. For
OpenClaw, `observe-only` is a collapsed label: the plugin entry is not disabled
but is not armed to block, which covers `enforce: false` and also a disabled
`actionGuard` or `interceptor`. `off` is a disabled plugin entry. For Claude
Code, `advisory` is the hook wired with the signed guard on in Watch only
(ordinary dangerous calls run with a logged warning; catastrophic calls and
calls that would change the guard itself are still denied), and `off` is the
hook wired with the signed guard not on. `Guard off` beside
`observe-only` is consistent, and doctor prints this legend under the table
whenever a host shows one of those words.

The OpenClaw "multiple install dirs" warning lists every
`~/.openclaw/npm/projects/*` directory it found and which one OpenClaw's install
index names as the install. The index records an install, not what the running
gateway loaded. The row's opening sentence still says "prune the stale
duplicate" (older wording), but it does not identify which directory is stale,
and the row says so: doctor does not say which, if any, is stale or safe to
delete, so inspect each before removing anything by hand. It prints no removal
command; `shieldcortex repair` remains the remedy.

## Uninstall

```bash
shieldcortex openclaw uninstall
```

## Related

- [README](../README.md)
- [OpenClaw plugin README](../plugins/openclaw/README.md)
- [Architecture](../ARCHITECTURE.md)
