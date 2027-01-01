# ShieldCortex — Hermes plugin

Brings ShieldCortex's defence pipeline to the **Hermes** agent runtime, the way
`shieldcortex-realtime` does for OpenClaw. Hermes is Python and diverges from
OpenClaw, so this is a Hermes-native plugin, not a shim.

## Phase 1 (this)

`register(ctx)` registers a **`pre_tool_call`** gate. Before every Hermes tool
execution it asks Action Guard (`POST /api/v1/action-guard`, the same
`evaluateToolCall` the Claude hook and OpenClaw interceptor run) and
**hard-blocks** `block` / `require_approval` by returning
`{"action": "block", "message": …}` (Hermes honours first-block-wins; it has
no approval prompt).

- **Enforce by default (v4.47.2).** The gate blocks out of the box. To watch what
  *would* be blocked without blocking (advisory / warn-only), opt out explicitly
  with `SHIELDCORTEX_ENFORCE=0` (also accepts `false` / `no` / `off` / `advisory`).
  Earlier releases defaulted to advisory and required `SHIELDCORTEX_ENFORCE=1` to
  block — that opt-in is no longer needed.
- **API-outage fallback.** If the ShieldCortex API is unreachable, a
  dependency-free fallback scan (ported from — and kept in sync with — the
  OpenClaw interceptor and Claude Code hook) still runs. While the API is
  unreachable, its bounded fallback scan blocks the self-protection and
  catastrophic shapes it recognises in every mode, and recognised dangerous
  shapes while enforcing (the default). In advisory mode, the fallback blocks
  only the recognised self-protection and catastrophic shapes, and a fallback
  surface it cannot read in full (below). To
  bound guard evaluation cost, the fallback measures the surface it scans:
  the command, path, URL and data fields it reads (the same fields for
  every tool), joined with three spaces, counted in code points. A surface
  longer than 2,304 code points is blocked while enforcing, with its own
  size-limit reason ("restore the scanner or submit a smaller task"), not
  as a pattern match. One longer than 4,096 code points, which the fallback
  cannot read in full, is blocked in every mode: it fails closed when the
  guard cannot read the complete fallback surface.
  Anything the fallback does not recognise still fails open — a down scanner
  must not wedge an agent doing normal work. Every degraded decision is logged
  AND leaves a `gate_degraded` entry in the shared
  `~/.shieldcortex/audit/realtime-*.jsonl` stream, so "could not scan" is
  distinguishable from "scanned & allowed".

## Requires

A running ShieldCortex **API server** (the "Python via REST" surface):
`http://127.0.0.1:3001` by default — override with `SHIELDCORTEX_API_URL`.
The Hermes plugin contacts a ShieldCortex server on the same machine directly,
without a proxy. It picks up the server's current token by itself. A second
server start that fails doesn't change the token file.

## Install (Hermes)

Drop this folder at `~/.hermes/plugins/shieldcortex/` and enable it:
`hermes plugins enable shieldcortex` (or add to `plugins.enabled` in
`~/.hermes/config.yaml`).

## Test

Core logic is unit-tested with no Hermes SDK required:

```bash
python3 -m unittest discover -s plugins/hermes/shieldcortex/tests
```

## Roadmap (Phase 2)

- `transform_tool_result` / `transform_terminal_output` — scrub injection / leaks
  out of fetched content before the model sees it (Environment Firewall parity).
- `pre_llm_call` — inject recall / guardrail context (`{"context": …}`).
- `pre_approval_request` — attach an **Overseer Guard** report (manipulation of the
  human approver) at Hermes' approval boundary.
- `memory/shieldcortex` **MemoryProvider** — guard `on_memory_write` (admission to
  durable memory) + `prefetch` / `on_pre_compress` (recall lifecycle).

## Hermes integration reference

Plugin model and hook/memory APIs per TARS (runs native on Hermes):
`~/.hermes/hermes-agent/website/docs/{guides/build-a-hermes-plugin,user-guide/features/hooks}.md`,
`hermes_cli/plugins.py`, `agent/memory_provider.py`. Hermes hooks used:
`pre_tool_call` (block-capable), plus Phase-2 `transform_*`, `pre_llm_call`,
`pre_approval_request`, and the `MemoryProvider` lifecycle.
