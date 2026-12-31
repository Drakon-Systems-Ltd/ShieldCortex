# Capture distill — zero-config defaults (all providers)

**Date:** 2026-08-18  
**PR:** #355 · Track C / epic #347

## What a normal user does

**Nothing extra** in most setups, if they already use **any** of:

- Hermes (any logged-in provider), or
- Claude Code / Claude Max OAuth, or
- standard env API keys (`OPENAI_API_KEY` / `ANTHROPIC_API_KEY`)

1. ShieldCortex with capture hooks on (`setup --with-stop-hook --with-session-end` or plane flags).
2. Distill auth + cheap model resolve automatically when they clearly belong together. For the other setups see "Key, address and model".

## Resolution order

1. **API keys**
   1. The distill key: `SHIELDCORTEX_DISTILL_API_KEY`, `memory.distill.apiKey`, `autoMemory.distillApiKey`. When one is set, it decides alone.
   2. On OpenClaw: the credentials OpenClaw has. When there are any, nothing below is tried.
   3. `OPENAI_API_KEY`, then `ANTHROPIC_API_KEY`. When one is set, nothing below is tried.
2. **On-disk auth** (OAuth + pools), first hit wins:
   1. Hermes itself is asked, `active_provider` first (whatever they already use), then `xai-oauth`, `openai-codex`, `anthropic`, `qwen-oauth`, `minimax-oauth`, `nous`, `openai-api`, `gemini`, `xai`, `deepseek`, `openrouter`
   2. Hermes's `auth.json` is read in the same order, with **Claude Max / Claude Code OAuth** (`~/.claude/.credentials.json`) after `anthropic`
3. Else **regex L0** only (no silent pretend-distill)

## Key, address and model

A request is sent only when the key, the address and the model belong together. Otherwise nothing is sent: the default mode uses regex, an explicit distill mode skips, and the log usually says what to set. It does not when an OpenClaw login file does not name its provider or names one that is not in the try-order, or when the request was made and the address redirects or fails.

The points on general keys, stored logins and the OpenClaw config describe a setup without a distill address. With one, the point "Distill address" decides where a request may go.

- **Whose key it is:** the variable or the provider id says it, and at a known host a known key prefix must not contradict it. The OpenAI slot is the exception (`OPENAI_API_KEY` and every login labelled OpenAI): there a known prefix names the owner, so an OpenRouter key fits OpenRouter's address. A key for one provider does not go to another provider's known host.
- **General keys:** `OPENAI_BASE_URL` applies to `OPENAI_API_KEY` only, `ANTHROPIC_BASE_URL` to `ANTHROPIC_API_KEY` only. Without them the key goes to its provider's own address. `OPENAI_API_KEY` and `OPENAI_BASE_URL` are a pair: when that address is the one used, a key without a known prefix belongs to the provider there (for example DeepSeek or Nous), and the default model and the format follow that provider. The same holds for the key and address of `openai-api` in Hermes, which are these two variables. An address from the distill settings or the OpenClaw config does not do this. At a custom host a known prefix in `OPENAI_API_KEY` also decides the format: an Anthropic key is sent in Anthropic format. A stored login labelled OpenAI is sent in OpenAI format there. `ANTHROPIC_BASE_URL` may be Anthropic's own or a custom host.
- **Distill address:** when `SHIELDCORTEX_DISTILL_BASE_URL` or `memory.distill.baseUrl` is set, no request goes to another host. A distill key and keys from the environment may go to a custom host given this way, whatever the OpenClaw config says. A stored login or a key from the OpenClaw config goes there only when its own address (stored with it, in the entry, or else its provider's) has the same scheme, host and port, or when both are known hosts of the same provider. On OpenClaw, at a custom host, `OPENAI_API_KEY` is tried before `ANTHROPIC_API_KEY` and `CLAUDE_API_KEY`, whatever the main model is.
- **Stored logins** go to the address stored with them, else to a known address in the OpenClaw config, else to their provider's address. A provider without a known address is skipped unless an address is stored with the login. In an OpenClaw login file the address next to the key counts, else the one at the top; when the file has a different address anywhere, or names another provider, the login is not used.
- **An address in the OpenClaw config** (`models.providers.<p>.baseUrl`, or on one of its models): a known host of that provider is accepted. On the entry it is the address of the request, unless one is stored with the login; on a model it changes nothing. A key without a known prefix is not sent there when its own variable (such as `OPENAI_BASE_URL`) names another known company or holds an address that cannot be used. With any other address, or a value that is no usable address (also a blank one or `null`; only a missing `baseUrl` is not set), no OpenClaw credential of that provider is used, whether it comes from the environment, a login file or the entry itself; the next provider is tried. When OpenClaw has no credential at all, the Hermes and Claude logins are tried as usual. A key given as a reference (SecretRef) is not read; it counts as a credential only when that provider has any other address.
- **OpenClaw config that cannot be read in full:** when `openclaw.json` is not strict JSON (a comment is enough), has a `$include`, or `OPENCLAW_CONFIG_PATH`, `OPENCLAW_STATE_DIR` or `OPENCLAW_PROFILE` point OpenClaw at another file, no OpenClaw credential is used. With a distill address, of the OpenClaw credentials only environment keys go there. No config file is fine.
- **Model:** a model of one company (Claude, GPT, Grok, Gemini, DeepSeek, MiniMax, Qwen) is not sent to another company's host. A model you set for distill is also used with a key from OpenClaw; a model setting that is not text (`null` counts as not set) means that nothing is sent. OpenRouter, Nous, Qwen and custom hosts take any model.
- **Addresses:** a known host needs `https`. An address with a username or password is not used. Redirects are not followed.
- **An address that redirects or fails:** the session gets no notes from that capture, not even with the built-in patterns, in Claude Code and in OpenClaw. The log has a fixed word for it (such as `request-failed` or `timeout`) or the HTTP status. The pre-compact hook of Claude Code is separate: it uses only the built-in patterns and makes no such request.

To use another address, set `SHIELDCORTEX_DISTILL_API_KEY` together with `SHIELDCORTEX_DISTILL_BASE_URL`.

## Cheap default models (background distill, not main chat)

The table lives in `scripts/lib/distill-models.mjs`, with what each model needs in
the request. Checked against the providers' model lists on 2026-12-31.

| Provider family | Default distill model |
|---|---|
| xAI OAuth / Grok | `grok-4.3` |
| OpenAI Codex | `gpt-6-luna` |
| OpenAI API | `gpt-6-luna` |
| Anthropic pool / Claude OAuth | `claude-haiku-5-5` |
| Gemini | `gemini-3.5-flash-lite` |
| DeepSeek | `deepseek-flash` |
| Qwen OAuth | `qwen3.6-flash` |
| MiniMax OAuth | `MiniMax-M3.1-Flash` |
| Nous | `openai/gpt-6-luna` |
| OpenRouter | `openai/gpt-6-luna` |

No request sends `temperature`. A thinking or reasoning field is added only for a model
in the table, at its provider's own address. At a custom address, or for a model you
choose that is not in the table, no such field is sent.

## Overrides (optional)

| Goal | How |
|---|---|
| Disable the Hermes and Claude logins (OpenClaw's own credentials stay in use) | `SHIELDCORTEX_DISTILL_OAUTH=0` |
| Force provider try-order | `SHIELDCORTEX_DISTILL_OAUTH_PROVIDER=anthropic,claude-oauth,xai-oauth` |
| Stronger model | `SHIELDCORTEX_DISTILL_MODEL=grok-4.6` |
| Regex only (Claude Code hooks) | `autoMemory.captureMode: "regex"` |

## What users do **not** need

- A separate distill API key
- To re-login for memory
- To pick a distill model
- To change their main chat model

## Cost posture

Stop ~1-in-5 + session-end; short JSON out; cheap model default.  
Main frontier models stay for interactive work.
