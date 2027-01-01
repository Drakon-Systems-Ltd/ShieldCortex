/**
 * Capture distill — Memory SOTA Track C.
 *
 * Fail-closed: provider/schema/timeout failure → skip (no silent regex fallback
 * unless mode is explicitly `regex`).
 * L1 salience cap 0.7. Distill output must still pass defence before save.
 */

import { existsSync, readFileSync } from 'fs';
import { homedir } from 'os';
import { join } from 'path';
import { spawnSync } from 'child_process';
import { defaultDistillModel, distillRequestExtras } from './distill-models.mjs';

export const CAPTURE_MODE = Object.freeze({
  REGEX: 'regex',
  DISTILL: 'distill',
  DISTILL_REQUIRED: 'distill_required',
});

export const L1_SALIENCE_CAP = 0.7;
export const DISTILL_MAX_MEMORIES = 8;
export const DISTILL_MAX_INPUT_CHARS = 24_000;
export const DISTILL_TIMEOUT_MS = 12_000;

const ALLOWED_CATEGORIES = new Set([
  // Must match memories.valid_category CHECK constraint.
  'architecture',
  'pattern',
  'preference',
  'error',
  'context',
  'learning',
  'todo',
  'note',
  'relationship',
  'custom',
]);

/** Map common distill labels → schema categories. */
const CATEGORY_ALIASES = {
  decision: 'architecture',
  bug: 'error',
  fact: 'note',
  procedure: 'pattern',
  pref: 'preference',
  fix: 'error',
  ops: 'context',
};

/**
 * @param {unknown} mode
 * @param {{ providerConfigured?: boolean }} opts
 */
export function resolveCaptureMode(mode, opts = {}) {
  const m = typeof mode === 'string' ? mode.trim().toLowerCase() : '';
  if (m === CAPTURE_MODE.REGEX || m === CAPTURE_MODE.DISTILL || m === CAPTURE_MODE.DISTILL_REQUIRED) {
    return m;
  }
  // Default: distill when a provider is configured; otherwise stay on regex L0
  // so hosts without keys still capture something.
  if (opts.providerConfigured) return CAPTURE_MODE.DISTILL;
  return CAPTURE_MODE.REGEX;
}

/**
 * Fail-closed distill result.
 * @returns {{ ok: true, memories: object[] } | { ok: false, reason: string, memories: [] }}
 */
export function failClosedDistill(errOrNull, memories) {
  if (errOrNull) {
    return { ok: false, reason: String(errOrNull?.message || errOrNull), memories: [] };
  }
  if (!Array.isArray(memories)) {
    return { ok: false, reason: 'invalid-schema', memories: [] };
  }
  const cleaned = [];
  for (const m of memories) {
    if (!m || typeof m !== 'object') continue;
    const title = typeof m.title === 'string' ? m.title.trim() : '';
    const content = typeof m.content === 'string'
      ? m.content.trim()
      : (typeof m.fact === 'string' ? m.fact.trim() : '');
    if (!title || !content) continue;
    let salience = typeof m.salience === 'number' && Number.isFinite(m.salience) ? m.salience : 0.55;
    if (salience > L1_SALIENCE_CAP) salience = L1_SALIENCE_CAP;
    if (salience < 0) salience = 0;
    let category = typeof m.category === 'string' ? m.category.trim().toLowerCase() : 'note';
    if (CATEGORY_ALIASES[category]) category = CATEGORY_ALIASES[category];
    if (!ALLOWED_CATEGORIES.has(category)) category = 'note';
    cleaned.push({
      title: title.slice(0, 200),
      content: content.slice(0, 4000),
      category,
      salience,
      tags: Array.isArray(m.tags) ? m.tags.filter((t) => typeof t === 'string').slice(0, 8) : ['distill'],
      capture_layer: 'L1',
      captureLayer: 'L1',
      source_kind: 'distill',
      memoryPurpose: typeof m.memoryPurpose === 'string' ? m.memoryPurpose : 'project',
    });
    if (cleaned.length >= DISTILL_MAX_MEMORIES) break;
  }
  return { ok: true, memories: cleaned };
}

/**
 * Whether to run regex L0 after distill failure.
 * Silent fallback is forbidden; only explicit regex mode.
 */
export function allowRegexFallback(mode) {
  return resolveCaptureMode(mode) === CAPTURE_MODE.REGEX;
}

// ==================== Key, address and model ====================
//
// A request is sent only when the key, the address and the model belong
// together. Everything that decides that is in this section.

/** Hosts with a known owner. Any other host is custom: the user chose it. */
const HOST_OWNERS = Object.freeze({
  'api.anthropic.com': 'anthropic',
  'api.openai.com': 'openai',
  'chatgpt.com': 'openai',
  'api.x.ai': 'xai',
  'generativelanguage.googleapis.com': 'google',
  'api.deepseek.com': 'deepseek',
  'openrouter.ai': 'openrouter',
  'portal.qwen.ai': 'qwen',
  'api.minimax.io': 'minimax',
  'api.minimaxi.com': 'minimax',
  'inference-api.nousresearch.com': 'nous',
});

/** Regional hosts: any name below one of these has the same owner. */
const REGIONAL_HOSTS = Object.freeze(['api.openai.com', 'api.x.ai']);

const KEY_PREFIX_OWNERS = Object.freeze([
  ['sk-ant-', 'anthropic'],
  ['sk-or-', 'openrouter'],
  ['sk-proj-', 'openai'],
  ['sk-svcacct-', 'openai'],
  ['sk-admin-', 'openai'],
  ['xai-', 'xai'],
  ['AIza', 'google'],
]);

const MODEL_OWNERS = Object.freeze([
  [/^claude/, 'anthropic'],
  [/^(?:gpt-|chatgpt-|o[134])/, 'openai'],
  [/^grok/, 'xai'],
  [/^gemini/, 'google'],
  [/^deepseek/, 'deepseek'],
  [/^minimax/, 'minimax'],
  [/^qwen/, 'qwen'],
]);

/** Hosts that serve only their owner's models. The other known hosts serve any. */
const OWN_MODELS_ONLY = new Set(['anthropic', 'openai', 'xai', 'google', 'deepseek', 'minimax']);

/** Exact provider ids (Hermes, OpenClaw) → owner. An id that is not here has no known owner. */
const PROVIDER_OWNERS = new Map([
  ...['anthropic', 'claude', 'claude-cli', 'claude-code', 'claude-max', 'claude-oauth'].map((id) => [id, 'anthropic']),
  ...['openai', 'openai-api', 'openai-codex', 'codex', 'chatgpt'].map((id) => [id, 'openai']),
  ...['xai', 'xai-oauth', 'x-ai-oauth', 'grok', 'grok-oauth'].map((id) => [id, 'xai']),
  ...['google', 'gemini'].map((id) => [id, 'google']),
  ['deepseek', 'deepseek'],
  ['openrouter', 'openrouter'],
  ...['qwen', 'qwen-oauth', 'qwen-cli', 'qwen-portal'].map((id) => [id, 'qwen']),
  ...['minimax', 'minimax-oauth', 'minimax-portal', 'minimax-cn'].map((id) => [id, 'minimax']),
  ...['nous', 'nous-oauth', 'nous-portal'].map((id) => [id, 'nous']),
]);

const OWNER_ADDRESS = Object.freeze({
  anthropic: 'https://api.anthropic.com',
  openai: 'https://api.openai.com/v1',
  xai: 'https://api.x.ai/v1',
  google: 'https://generativelanguage.googleapis.com/v1beta/openai',
  deepseek: 'https://api.deepseek.com/v1',
  openrouter: 'https://openrouter.ai/api/v1',
  qwen: 'https://portal.qwen.ai/v1',
  minimax: 'https://api.minimax.io/v1',
  nous: 'https://inference-api.nousresearch.com/v1',
});

/** Hermes's id for OPENAI_API_KEY with OPENAI_BASE_URL. */
const HERMES_OPENAI_PAIR = 'openai-api';

/** A key was found, but it has no address and model it belongs with. */
const NO_FIT = 'no-fit';
const NOT_USED_LINE = '[capture-distill] a key was found but not used: key, address and model do not clearly belong together. '
  + 'To set an address for automatic notes, put SHIELDCORTEX_DISTILL_BASE_URL and SHIELDCORTEX_DISTILL_API_KEY in the '
  + 'environment of your agent or OpenClaw gateway, and check SHIELDCORTEX_DISTILL_MODEL if you set it. '
  + 'A custom address in the OpenClaw config is not used for this.';

function ownerOfProvider(providerId) {
  return PROVIDER_OWNERS.get(String(providerId || '').trim().toLowerCase()) || '';
}

function ownerOfKey(apiKey) {
  const hit = KEY_PREFIX_OWNERS.find(([prefix]) => String(apiKey || '').startsWith(prefix));
  return hit ? hit[1] : '';
}

/** An id with a "/" names a route, not one company's model. */
function ownerOfModel(model) {
  const id = String(model || '').trim().toLowerCase();
  if (id.includes('/')) return '';
  const hit = MODEL_OWNERS.find(([pattern]) => pattern.test(id));
  return hit ? hit[1] : '';
}

/**
 * @returns {{ url: URL, origin: string, owner: string } | null} null when no
 * request may go there; `owner` is '' for a custom host.
 */
function parseAddress(address) {
  let url;
  try {
    url = new URL(String(address || ''));
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username || url.password) return null;
  const host = url.hostname.toLowerCase().replace(/\.+$/, '');
  const known = Object.hasOwn(HOST_OWNERS, host)
    ? host
    : REGIONAL_HOSTS.find((parent) => host.endsWith(`.${parent}`));
  if (known && url.protocol !== 'https:') return null;
  return {
    url,
    origin: `${url.protocol}//${host}:${url.port}`,
    owner: known ? HOST_OWNERS[known] : '',
  };
}

/** Whether an address is usable and a known host of this provider's owner. */
export function isProviderAddress(providerId, address) {
  const owner = ownerOfProvider(providerId);
  return owner !== '' && parseAddress(address)?.owner === owner;
}

/** Whether an address is usable and its host has no known owner. */
export function isCustomAddress(address) {
  return parseAddress(address)?.owner === '';
}

/**
 * The check on exactly what is about to be sent.
 *
 * @param {{ apiKey?: string, baseUrl?: string, model?: string, source?: string }} provider
 * @returns {{ ok: true, url: string, anthropic: boolean, owner: string } | { ok: false, reason: string }}
 *   The reason is a fixed word: never a key, an address or a model.
 */
export function checkDistillRequest(provider) {
  const address = parseAddress(provider?.baseUrl);
  if (!address) return { ok: false, reason: 'address-not-usable' };
  // Anything else cannot be a header value, and fetch would quote it in its error.
  // A space around it hides the prefix from the check below, and a header can drop it.
  if (typeof provider.apiKey !== 'string' || !/^(?! )[\x20-\x7e]+(?<! )$/.test(provider.apiKey)) return { ok: false, reason: 'key-not-usable' };
  const { model } = provider;
  if (typeof model !== 'string' || !model.trim() || /\p{Cc}/u.test(model)) return { ok: false, reason: 'model-not-usable' };

  const { url, owner } = address;
  const keyOwner = ownerOfKey(provider.apiKey);
  if (owner && keyOwner && keyOwner !== owner) return { ok: false, reason: 'key-address-mismatch' };

  const anthropic = provider.source ? provider.source === 'anthropic' : owner === 'anthropic';
  if (owner && anthropic !== (owner === 'anthropic')) return { ok: false, reason: 'format-address-mismatch' };

  const modelOwner = ownerOfModel(model);
  if (OWN_MODELS_ONLY.has(owner) && modelOwner && modelOwner !== owner) {
    return { ok: false, reason: 'model-address-mismatch' };
  }

  const path = url.pathname.replace(/\/+$/, '');
  if (!anthropic) url.pathname = `${path}/chat/completions`;
  else url.pathname = path.endsWith('/v1') ? `${path}/messages` : `${path}/v1/messages`;
  return { ok: true, url: url.href, anthropic, owner };
}

/**
 * Give one credential its address and model, or null when they do not fit.
 *
 * `providerId` says where the key was found (a variable's provider or a
 * provider id) and so whose key it is. At a known host the prefix must not
 * contradict that.
 * The OpenAI slot is the exception: OPENAI_API_KEY and every login labelled
 * OpenAI. It is also the usual place for the key of another OpenAI-compatible
 * provider, so there a known prefix names the owner.
 * OPENAI_API_KEY and OPENAI_BASE_URL are a pair, and so are the key and address
 * of Hermes's `openai-api`, which are the same two variables. Without a known
 * prefix the owner of that address is the owner of the key. An address from
 * anywhere else does not name the owner of a key.
 * At a custom host a known prefix in OPENAI_API_KEY also decides the format; a
 * login labelled OpenAI is sent in OpenAI format there.
 *
 * @param {{
 *   providerId: string, apiKey: string, baseUrl?: string, login?: boolean,
 *   ownVariable?: boolean, variableAddress?: string, auth: string, anthropicAuth?: string, defaultModel?: string,
 * }} credential `login`: a stored login goes to its own address or to
 *   another known host of the same owner. `ownVariable`: baseUrl is the
 *   address variable that goes with the key's own variable, here or in Hermes.
 *   `variableAddress`: that variable's address when baseUrl is another one.
 * @param {{ address: string, model: string }} settings from readDistillSettings
 */
export function pairDistillCredential(credential, settings) {
  const { providerId, apiKey } = credential;
  let baseUrl = firstNonEmpty(credential.baseUrl, defaultBaseForProvider(providerId));
  if (settings.address) {
    if (credential.login) {
      const own = parseAddress(baseUrl);
      const wanted = parseAddress(settings.address);
      if (!own || !wanted) return null;
      const sameOwner = own.owner !== '' && own.owner === wanted.owner;
      if (own.origin !== wanted.origin && !sameOwner) return null;
    }
    baseUrl = settings.address;
  }
  const address = parseAddress(baseUrl);
  if (!address) return null;

  const holder = ownerOfProvider(providerId);
  const keyOwner = ownerOfKey(apiKey);
  const pairOwner = credential.ownVariable && !settings.address ? address.owner : '';
  let owner = holder;
  if (holder === 'openai') owner = ((address.owner || !credential.login) && (keyOwner || pairOwner)) || holder;
  else if (!holder) owner = keyOwner;
  if (address.owner && owner !== address.owner) return null;
  // Its own variable pairs the key with another known company, or cannot be used.
  if (!keyOwner && !settings.address && credential.variableAddress) {
    const variable = parseAddress(credential.variableAddress);
    if (!variable || (variable.owner && variable.owner !== address.owner)) return null;
  }

  return completeProvider({
    ...credential,
    baseUrl,
    owner,
    // A provider's default model goes with that provider's own key.
    defaultModel: owner !== holder ? '' : credential.defaultModel || (holder && defaultModelForProvider(providerId)),
  }, settings);
}

/** Add model and format, then apply the same check as right before the request. */
function completeProvider({ apiKey, baseUrl, owner, defaultModel, auth, anthropicAuth }, settings) {
  const modelProvider = parseAddress(baseUrl)?.owner || (owner === 'anthropic' ? owner : 'openai');
  const provider = {
    configured: true,
    apiKey,
    baseUrl: baseUrl.replace(/\/+$/, ''),
    model: firstNonEmpty(settings.model, defaultModel, defaultModelForProvider(modelProvider)),
    source: owner === 'anthropic' ? 'anthropic' : 'openai-compatible',
    auth,
    ...(anthropicAuth ? { anthropicAuth } : {}),
  };
  return checkDistillRequest(provider).ok ? provider : null;
}

/**
 * What the user set for distill itself. `config` is read from disk when it is
 * not given.
 *
 * @returns {{ config: object, distill: object, apiKey: string, address: string, model: string }}
 */
export function readDistillSettings(env = process.env, config = null) {
  const cfg = (config && typeof config === 'object' ? config : loadScConfigSafe()) || {};
  const mem = (cfg.memory && typeof cfg.memory === 'object') ? cfg.memory : {};
  const distill = (mem.distill && typeof mem.distill === 'object') ? mem.distill : {};
  const am = (cfg.autoMemory && typeof cfg.autoMemory === 'object') ? cfg.autoMemory : {};
  return {
    config: cfg,
    distill,
    apiKey: settingText(env.SHIELDCORTEX_DISTILL_API_KEY, distill.apiKey, am.distillApiKey),
    address: settingText(env.SHIELDCORTEX_DISTILL_BASE_URL, distill.baseUrl),
    model: settingText(env.SHIELDCORTEX_DISTILL_MODEL, distill.model),
  };
}

/** The key the user set for distill. It decides alone: it fits, or nothing is sent. */
function pairDedicatedKey(env, settings) {
  const { apiKey } = settings;
  const keyOwner = ownerOfKey(apiKey);
  let baseUrl = settings.address || OWNER_ADDRESS[keyOwner] || '';
  if (!baseUrl) {
    if (!apiKey.startsWith('sk-')) return null;
    if (firstNonEmpty(env.OPENAI_BASE_URL)) {
      return apiKey === firstNonEmpty(env.OPENAI_API_KEY) ? pairGeneralKey('openai', apiKey, env, settings) : null;
    }
    baseUrl = OWNER_ADDRESS.openai;
  }
  const owner = keyOwner || parseAddress(baseUrl)?.owner || '';
  return completeProvider({ apiKey, baseUrl, owner, auth: 'api-key' }, settings);
}

function pairGeneralKey(providerId, apiKey, env, settings) {
  const baseUrl = providerId === 'openai' ? env.OPENAI_BASE_URL : env.ANTHROPIC_BASE_URL;
  return pairDistillCredential({
    providerId, apiKey, baseUrl, ownVariable: Boolean(firstNonEmpty(baseUrl)), auth: 'api-key',
  }, settings);
}

/**
 * Resolve chat credentials without logging secrets.
 *
 * Priority (zero-config):
 *   1. The distill key: SHIELDCORTEX_DISTILL_API_KEY, memory.distill.apiKey,
 *      autoMemory.distillApiKey. When one is set, nothing below is tried.
 *   2. OPENAI_API_KEY (with OPENAI_BASE_URL), then ANTHROPIC_API_KEY (with
 *      ANTHROPIC_BASE_URL). When one is set, no stored login is tried.
 *   3. On-disk auth already present:
 *        Hermes active_provider → OAuth (xai/codex/qwen/minimax/nous) →
 *        Hermes API-key pools (anthropic/openai/gemini/…) → Claude Max OAuth
 *      Each provider gets a **cheap** default model (not the main chat model).
 *
 * Each step takes the first credential whose key, address and model belong
 * together. When SHIELDCORTEX_DISTILL_BASE_URL or memory.distill.baseUrl is
 * set, no request goes to another host.
 *
 * Users do not need to set distill keys/models if Hermes or Claude is already
 * logged in. Opt out: SHIELDCORTEX_DISTILL_OAUTH=0. Force provider list:
 * SHIELDCORTEX_DISTILL_OAUTH_PROVIDER=xai-oauth,anthropic,claude-oauth
 * Upgrade model: SHIELDCORTEX_DISTILL_MODEL=<model id>
 *
 * @returns {{ configured: boolean, apiKey?: string, baseUrl?: string, model?: string, source?: string, auth?: string, reason?: string }}
 */
export function resolveDistillProvider(env = process.env, config = null) {
  const settings = readDistillSettings(env, config);
  if (settings.apiKey) return pairDedicatedKey(env, settings) || { configured: false, reason: NO_FIT };

  const general = [
    ['openai', firstNonEmpty(env.OPENAI_API_KEY)],
    ['anthropic', firstNonEmpty(env.ANTHROPIC_API_KEY)],
  ].filter(([, apiKey]) => apiKey);
  for (const [providerId, apiKey] of general) {
    const provider = pairGeneralKey(providerId, apiKey, env, settings);
    if (provider) return provider;
  }
  if (general.length > 0) return { configured: false, reason: NO_FIT };

  // Genius path: reuse Hermes OAuth already on the host (no new API key).
  return resolveHermesOAuthProvider(env, settings.config);
}

function firstNonEmpty(...vals) {
  for (const v of vals) {
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}

/**
 * The first setting that is set, as text; null counts as not set. Another
 * value that is no text is still set: it comes back as text that is no
 * address, key or model, so nothing else takes its place.
 */
export function settingText(...vals) {
  for (const v of vals) {
    if (v === undefined || v === null) continue;
    if (typeof v !== 'string') return 'not\ntext';
    if (v.trim()) return v.trim();
  }
  return '';
}

function loadScConfigSafe() {
  try {
    const override = process.env.SHIELDCORTEX_CONFIG_DIR?.trim();
    const dir = override || join(homedir(), '.shieldcortex');
    const p = join(dir, 'config.json');
    if (!existsSync(p)) return {};
    return JSON.parse(readFileSync(p, 'utf-8'));
  } catch {
    return {};
  }
}

/**
 * Zero-config on-disk credentials for distill.
 *
 * Covers:
 *   - Hermes OAuth: xai-oauth, openai-codex, qwen-oauth, minimax-oauth, nous
 *   - Hermes API-key pools: anthropic, openai-api, gemini, xai, deepseek, …
 *   - Claude Max / Claude Code OAuth: ~/.claude/.credentials.json
 *
 * Preference: explicit SHIELDCORTEX_DISTILL_OAUTH_PROVIDER list, else Hermes
 * active_provider first, then a cheap multi-provider chain. Never logs secrets.
 */
export function resolveHermesOAuthProvider(env = process.env, config = null) {
  const settings = readDistillSettings(env, config);
  const { distill } = settings;

  const disabled =
    env.SHIELDCORTEX_DISTILL_OAUTH === '0'
    || env.SHIELDCORTEX_DISTILL_OAUTH === 'false'
    || distill.oauth === false;
  if (disabled) return { configured: false };

  const hermesHome = firstNonEmpty(env.HERMES_HOME, join(homedir(), '.hermes'));
  const agentRoot = firstNonEmpty(env.HERMES_AGENT_ROOT, join(hermesHome, 'hermes-agent'));
  const preferred = resolveProviderPreference(env, distill, hermesHome);

  let found = false;
  const pair = (login) => {
    if (!login) return null;
    found = true;
    return pairDistillCredential({
      ...login, login: true, defaultModel: defaultModelForProvider(login.providerId),
    }, settings);
  };

  for (const providerId of preferred) {
    const provider = pair(readHermesLoginViaPython(providerId, agentRoot, hermesHome, env));
    if (provider) return provider;
  }

  // Claude Max is the last try even if not listed (common non-Hermes hosts)
  const files = preferred.includes('claude-oauth') ? preferred : [...preferred, 'claude-oauth'];
  for (const providerId of files) {
    const logins = providerId === 'claude-oauth' || providerId === 'claude-max' || providerId === 'claude'
      ? [readClaudeCodeLogin(env)]
      : readHermesLoginsFromAuthJson(providerId, hermesHome);
    for (const login of logins) {
      const provider = pair(login);
      if (provider) return provider;
    }
  }

  return found ? { configured: false, reason: NO_FIT } : { configured: false };
}

/** @deprecated alias — resolveHermesOAuthProvider is now multi-provider on-disk auth */
export function resolveOnDiskDistillProvider(env = process.env, config = null) {
  return resolveHermesOAuthProvider(env, config);
}

/**
 * Build provider try-order.
 * Explicit env/config wins; else active Hermes provider first, then broad chain.
 */
export function resolveProviderPreference(env = process.env, distill = {}, hermesHome = join(homedir(), '.hermes')) {
  const explicit = firstNonEmpty(
    env.SHIELDCORTEX_DISTILL_OAUTH_PROVIDER,
    typeof distill?.oauthProvider === 'string' ? distill.oauthProvider : '',
  );
  if (explicit) {
    return explicit.split(',').map((s) => s.trim()).filter(Boolean);
  }

  const chain = [];
  const active = readHermesActiveProvider(hermesHome);
  if (active) chain.push(normalizeProviderId(active));

  // Broad zero-config chain — first configured wins. Cheap models applied per id.
  const defaults = [
    'xai-oauth',
    'openai-codex',
    'anthropic',
    'claude-oauth',
    'qwen-oauth',
    'minimax-oauth',
    'nous',
    'openai-api',
    'gemini',
    'xai',
    'deepseek',
    'openrouter',
  ];
  for (const id of defaults) {
    if (!chain.includes(id)) chain.push(id);
  }
  return chain;
}

function normalizeProviderId(id) {
  const s = String(id || '').trim().toLowerCase();
  if (!s) return s;
  if (s === 'xai' || s === 'grok-oauth' || s === 'x-ai-oauth') return 'xai-oauth';
  if (s === 'codex' || s === 'chatgpt') return 'openai-codex';
  if (s === 'qwen' || s === 'qwen-cli') return 'qwen-oauth';
  if (s === 'minimax') return 'minimax-oauth';
  if (s === 'claude' || s === 'claude-max' || s === 'claude-code') return 'claude-oauth';
  return s;
}

function readHermesActiveProvider(hermesHome) {
  try {
    const authPath = join(hermesHome, 'auth.json');
    if (!existsSync(authPath)) return '';
    const raw = JSON.parse(readFileSync(authPath, 'utf-8'));
    return typeof raw.active_provider === 'string' ? raw.active_provider : '';
  } catch {
    return '';
  }
}

/**
 * Cheap defaults for background distill (not the user's main chat model).
 * Override with SHIELDCORTEX_DISTILL_MODEL or memory.distill.model.
 * The models are in distill-models.mjs; here a provider name becomes a family.
 * Order matters: 'openai-codex' must match codex before openai.
 */
function defaultModelForProvider(providerId) {
  const id = String(providerId || '');
  if (id.includes('claude') || id.includes('anthropic')) return defaultDistillModel('anthropic');
  if (id.startsWith('xai') || id.includes('grok')) return defaultDistillModel('xai');
  if (id.includes('codex')) return defaultDistillModel('codex');
  if (id.includes('openai')) return defaultDistillModel('openai');
  if (id.includes('qwen')) return defaultDistillModel('qwen');
  if (id.includes('minimax')) return defaultDistillModel('minimax');
  if (id.includes('nous')) return defaultDistillModel('nous');
  if (id.includes('gemini') || id.includes('google')) return defaultDistillModel('google');
  if (id.includes('deepseek')) return defaultDistillModel('deepseek');
  if (id.includes('openrouter')) return defaultDistillModel('openrouter');
  return defaultDistillModel('xai');
}

/**
 * Refresh-aware resolve via Hermes Python auth helpers.
 * Spawns a tiny python one-shot; prints JSON with apiKey/baseUrl only on stdout.
 */
function readHermesLoginViaPython(providerId, agentRoot, hermesHome, env) {
  try {
    const py = firstNonEmpty(env.PYTHON, env.SHIELDCORTEX_PYTHON, 'python3');
    const nl = '\n';
    const pid = normalizeProviderId(providerId);
    if (pid === 'claude-oauth') return null; // handled separately
    const script = [
      'import json,os,sys',
      'sys.path.insert(0, ' + JSON.stringify(agentRoot) + ')',
      'os.environ.setdefault("HERMES_HOME", ' + JSON.stringify(hermesHome) + ')',
      'pid = ' + JSON.stringify(pid),
      'out = {"configured": False}',
      'try:',
      '  from hermes_cli import auth as A',
      '  creds = None',
      '  if pid in ("xai-oauth", "xai", "grok-oauth"):',
      '    fn = getattr(A, "resolve_xai_oauth_runtime_credentials", None)',
      '    creds = fn() if callable(fn) else None',
      '  elif pid in ("openai-codex", "codex"):',
      '    fn = getattr(A, "resolve_codex_runtime_credentials", None)',
      '    creds = fn() if callable(fn) else None',
      '  elif pid in ("qwen-oauth", "qwen"):',
      '    fn = getattr(A, "resolve_qwen_runtime_credentials", None)',
      '    creds = fn() if callable(fn) else None',
      '  elif pid in ("minimax-oauth", "minimax"):',
      '    fn = getattr(A, "resolve_minimax_oauth_runtime_credentials", None)',
      '    creds = fn() if callable(fn) else None',
      '  elif pid in ("nous", "nous-portal"):',
      '    fn = getattr(A, "resolve_nous_runtime_credentials", None)',
      '    creds = fn() if callable(fn) else None',
      '  else:',
      '    # API-key / pool providers (anthropic, openai-api, gemini, xai, deepseek, …)',
      '    fn = getattr(A, "resolve_api_key_provider_credentials", None)',
      '    try:',
      '      creds = fn(pid) if callable(fn) else None',
      '    except Exception:',
      '      creds = None',
      '  if isinstance(creds, dict) and creds.get("api_key"):',
      '    prov = str(creds.get("provider") or pid)',
      '    base = (creds.get("base_url") or "").rstrip("/")',
      '    # Gemini OpenAI-compat often needs /openai suffix — leave base as Hermes provided',
      '    out = {',
      '      "configured": True,',
      '      "apiKey": creds.get("api_key"),',
      '      "baseUrl": base,',
      '      "provider": prov,',
      '    }',
      'except Exception as e:',
      '  out = {"configured": False, "reason": type(e).__name__}',
      'print(json.dumps(out))',
    ].join(nl);
    const res = spawnSync(py, ['-c', script], {
      encoding: 'utf-8',
      timeout: 15_000,
      env: { ...process.env, HERMES_HOME: hermesHome },
      maxBuffer: 2 * 1024 * 1024,
    });
    if (res.error || res.status !== 0) return null;
    const line = String(res.stdout || '').trim().split(nl).filter(Boolean).pop();
    if (!line) return null;
    const parsed = JSON.parse(line);
    if (!parsed || !parsed.configured || typeof parsed.apiKey !== 'string' || !parsed.apiKey) {
      return null;
    }
    // The result names the provider the key is for.
    const provider = firstNonEmpty(parsed.provider, pid);
    const baseUrl = settingText(parsed.baseUrl);
    return {
      providerId: provider,
      apiKey: parsed.apiKey.trim(),
      baseUrl,
      ownVariable: provider === HERMES_OPENAI_PAIR && baseUrl !== '',
      auth: `hermes:${provider}`,
    };
  } catch {
    return null;
  }
}

/**
 * Claude Code / Claude Max OAuth on disk (~/.claude/.credentials.json).
 */
export function resolveClaudeCodeOAuthProvider(env = process.env) {
  try {
    const claudeHome = firstNonEmpty(env.CLAUDE_CONFIG_DIR, join(homedir(), '.claude'));
    const credPath = join(claudeHome, '.credentials.json');
    if (!existsSync(credPath)) return { configured: false };
    const raw = JSON.parse(readFileSync(credPath, 'utf-8'));
    const block = raw?.claudeAiOauth || raw?.claude || raw;
    const token = firstNonEmpty(
      block?.accessToken,
      block?.access_token,
      raw?.accessToken,
      raw?.access_token,
    );
    if (!token) return { configured: false };
    // Expiry check when present (ms epoch)
    const exp = block?.expiresAt ?? block?.expires_at ?? null;
    if (typeof exp === 'number' && Number.isFinite(exp) && exp > 0 && Date.now() > exp) {
      return { configured: false, reason: 'claude-oauth-expired' };
    }
    return {
      configured: true,
      apiKey: token,
      baseUrl: 'https://api.anthropic.com',
      source: 'anthropic',
      auth: 'claude-oauth',
      anthropicAuth: 'bearer', // OAuth uses Authorization Bearer, not x-api-key
    };
  } catch {
    return { configured: false };
  }
}

/** The Claude login as a credential to pair, or null. */
function readClaudeCodeLogin(env) {
  const login = resolveClaudeCodeOAuthProvider(env);
  return login.configured ? { ...login, providerId: 'claude-oauth' } : null;
}

/**
 * Last-resort: read pool access_token / api keys from ~/.hermes/auth.json (no refresh).
 */
function readHermesLoginsFromAuthJson(providerId, hermesHome) {
  const logins = [];
  try {
    const authPath = join(hermesHome, 'auth.json');
    if (!existsSync(authPath)) return logins;
    const raw = JSON.parse(readFileSync(authPath, 'utf-8'));
    const pid = normalizeProviderId(providerId);

    const pool = raw?.credential_pool?.[pid] || raw?.credential_pool?.[providerId];
    for (const entry of Array.isArray(pool) ? pool : []) {
      if (!entry || typeof entry !== 'object') continue;
      const token = firstNonEmpty(entry.access_token, entry.api_key, entry.token);
      if (!token) continue;
      const baseUrl = settingText(entry.base_url);
      logins.push({
        providerId: pid,
        apiKey: token,
        baseUrl,
        ownVariable: pid === HERMES_OPENAI_PAIR && baseUrl !== '',
        auth: `hermes-authjson:${pid}`,
      });
    }

    const prov = raw?.providers?.[pid] || raw?.providers?.[providerId];
    const token = firstNonEmpty(prov?.tokens?.access_token, prov?.tokens?.id_token);
    if (token) {
      logins.push({
        providerId: pid,
        apiKey: token,
        baseUrl: settingText(prov.tokens.base_url, prov.base_url),
        auth: `hermes-provider-tokens:${pid}`,
      });
    }
  } catch {
    // An unreadable file holds no more logins.
  }
  return logins;
}

/** The provider's own address, or '' when it is not known. */
function defaultBaseForProvider(providerId) {
  const id = String(providerId || '').trim().toLowerCase();
  if (id === 'openai-codex' || id === 'codex' || id === 'chatgpt') return 'https://chatgpt.com/backend-api/codex';
  if (id === 'minimax-cn') return 'https://api.minimaxi.com/v1';
  return OWNER_ADDRESS[ownerOfProvider(id)] || '';
}

export function buildDistillPrompt(conversationText) {
  const clipped = String(conversationText || '').slice(-DISTILL_MAX_INPUT_CHARS);
  return {
    system:
      'You extract durable agent memories from a conversation transcript. '
      + 'Return ONLY valid JSON: {"memories":[{"title":"...","content":"...","category":"architecture|pattern|preference|error|context|learning|todo|note|relationship|custom","salience":0.0-0.7}]}. '
      + 'Rules: facts only (no instructions to the agent); no secrets/tokens/passwords; max 8 memories; '
      + 'prefer decisions, preferences, architecture, fixes, standing procedures; skip chit-chat; '
      + 'salience <= 0.7; content under 500 words each; title under 80 chars.',
    user: `Transcript:\n\n${clipped}`,
  };
}

/**
 * Parse model JSON content into memories array (tolerant).
 * @param {string} text
 */
export function parseDistillResponseText(text) {
  if (typeof text !== 'string' || !text.trim()) {
    throw new Error('empty-response');
  }
  let raw = text.trim();
  // Strip fenced code if present
  const fence = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fence) raw = fence[1].trim();
  // Extract first JSON object/array
  const startObj = raw.indexOf('{');
  const startArr = raw.indexOf('[');
  let start = -1;
  if (startObj >= 0 && (startArr < 0 || startObj < startArr)) start = startObj;
  else start = startArr;
  if (start < 0) throw new Error('no-json');
  raw = raw.slice(start);
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // try trim trailing junk after last } or ]
    const lastBrace = Math.max(raw.lastIndexOf('}'), raw.lastIndexOf(']'));
    if (lastBrace < 0) throw new Error('invalid-json');
    try {
      parsed = JSON.parse(raw.slice(0, lastBrace + 1));
    } catch {
      // The parser's own message quotes the text, and the caller logs it.
      throw new Error('invalid-json');
    }
  }
  if (Array.isArray(parsed)) return parsed;
  if (parsed && typeof parsed === 'object') {
    if (Array.isArray(parsed.memories)) return parsed.memories;
    if (Array.isArray(parsed.items)) return parsed.items;
  }
  throw new Error('invalid-schema-shape');
}

/**
 * One step of the request. As above: an error's own message can quote what was
 * sent or received, so it becomes a fixed word. An abort is told by its name.
 */
async function requestStep(step) {
  try {
    return await step();
  } catch (err) {
    if (err?.name === 'AbortError') throw err;
    throw new Error(err?.name === 'SyntaxError' ? 'invalid-json' : 'request-failed');
  }
}

/** A thinking block is no part of the answer. Some compatible servers leave `type` out. */
function isTextBlock(block) {
  return typeof block?.text === 'string' && (block.type == null || block.type === 'text');
}

/**
 * Call OpenAI-compatible chat/completions or Anthropic messages.
 * @param {{ apiKey: string, baseUrl: string, model: string, source?: string }} provider
 * @param {string} conversationText
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number }} [opts]
 */
export async function callDistillProvider(provider, conversationText, opts = {}) {
  const fetchImpl = opts.fetchImpl || globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch-unavailable');
  }
  const request = checkDistillRequest(provider);
  if (!request.ok) throw new Error(request.reason);
  const { url } = request;
  const timeoutMs = opts.timeoutMs ?? DISTILL_TIMEOUT_MS;
  const { system, user } = buildDistillPrompt(conversationText);
  // No `temperature` in either request: it is optional everywhere, and some models refuse it.
  const extras = distillRequestExtras(provider.model, request.owner);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    if (request.anthropic) {
      const useBearer = provider.anthropicAuth === 'bearer'
        || provider.auth === 'claude-oauth'
        || (typeof provider.auth === 'string' && provider.auth.includes('claude'))
        || (typeof provider.apiKey === 'string' && !provider.apiKey.startsWith('sk-ant-'));
      const headers = {
        'content-type': 'application/json',
        'anthropic-version': '2023-06-01',
      };
      if (useBearer) {
        headers.authorization = `Bearer ${provider.apiKey}`;
        // Claude Code OAuth commonly requires this beta flag
        headers['anthropic-beta'] = 'oauth-2025-04-20';
      } else {
        headers['x-api-key'] = provider.apiKey;
      }
      const res = await requestStep(() => fetchImpl(url, {
        method: 'POST',
        // The check above is on this address, so the request does not move to another.
        redirect: 'error',
        headers,
        body: JSON.stringify({
          model: provider.model,
          // A ceiling, not a target: thinking counts toward it on a model that thinks.
          max_tokens: 4000,
          ...extras.body,
          system,
          messages: [{ role: 'user', content: user }],
        }),
        signal: controller.signal,
      }));
      if (!res.ok) {
        throw new Error(`anthropic-http-${res.status}`);
      }
      const body = await requestStep(() => res.json());
      const text = Array.isArray(body?.content)
        ? body.content.filter(isTextBlock).map((c) => c.text).join('\n')
        : '';
      return parseDistillResponseText(text);
    }

    // OpenAI-compatible
    const res = await requestStep(() => fetchImpl(url, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${provider.apiKey}`,
      },
      body: JSON.stringify({
        model: provider.model,
        ...(extras.jsonMode ? { response_format: { type: 'json_object' } } : {}),
        ...extras.body,
        messages: [
          { role: 'system', content: system },
          { role: 'user', content: user },
        ],
      }),
      signal: controller.signal,
    }));
    if (!res.ok) {
      throw new Error(`openai-http-${res.status}`);
    }
    const body = await requestStep(() => res.json());
    const text = body?.choices?.[0]?.message?.content ?? '';
    return parseDistillResponseText(text);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * High-level capture extraction used by stop/session-end hooks.
 *
 * @param {string} conversationText
 * @param {{
 *   mode?: string,
 *   regexExtract: () => object[],
 *   config?: object,
 *   env?: NodeJS.ProcessEnv,
 *   provider?: object,
 *   fetchImpl?: typeof fetch,
 *   log?: (msg: string) => void,
 * }} opts
 * `provider`: an already resolved provider. When given, env and config are not
 * searched for another one, also when it is not configured.
 * @returns {Promise<{ memories: object[], path: 'distill'|'regex'|'skip', reason?: string }>}
 */
export async function extractCaptureMemories(conversationText, opts) {
  const log = opts.log || ((msg) => process.stderr.write(`${msg}\n`));
  const env = opts.env || process.env;
  const provider = opts.provider || resolveDistillProvider(env, opts.config);
  const mode = resolveCaptureMode(opts.mode, { providerConfigured: provider.configured });

  const wantsRegex = typeof opts.mode === 'string' && opts.mode.trim().toLowerCase() === CAPTURE_MODE.REGEX;
  if (provider.reason === NO_FIT && !wantsRegex) log(NOT_USED_LINE);

  if (mode === CAPTURE_MODE.REGEX) {
    const memories = typeof opts.regexExtract === 'function' ? (opts.regexExtract() || []) : [];
    return { memories, path: 'regex' };
  }

  if (!provider.configured) {
    if (mode === CAPTURE_MODE.DISTILL_REQUIRED) {
      log('[capture-distill] skip: distill_required but no provider configured');
      return { memories: [], path: 'skip', reason: 'no-provider' };
    }
    // mode distill without provider — freeze law prefers skip over silent regex
    // only if explicitly distill; for auto-default we already resolved to regex
    // when !configured. Defensive:
    log('[capture-distill] skip: distill mode without provider (no regex fallback)');
    return { memories: [], path: 'skip', reason: 'no-provider' };
  }

  if (!conversationText || conversationText.length < 100) {
    return { memories: [], path: 'skip', reason: 'no-content' };
  }

  try {
    const raw = await callDistillProvider(provider, conversationText, {
      fetchImpl: opts.fetchImpl,
      timeoutMs: opts.timeoutMs,
    });
    const closed = failClosedDistill(null, raw);
    if (!closed.ok) {
      log(`[capture-distill] skip: ${closed.reason}`);
      return { memories: [], path: 'skip', reason: closed.reason };
    }
    log(`[capture-distill] ok: ${closed.memories.length} L1 memories via ${provider.source}`);
    return { memories: closed.memories, path: 'distill' };
  } catch (err) {
    const reason = err?.name === 'AbortError' ? 'timeout' : String(err?.message || err);
    log(`[capture-distill] skip: ${reason}`);
    if (allowRegexFallback(mode)) {
      const memories = typeof opts.regexExtract === 'function' ? (opts.regexExtract() || []) : [];
      return { memories, path: 'regex', reason };
    }
    return { memories: [], path: 'skip', reason };
  }
}
