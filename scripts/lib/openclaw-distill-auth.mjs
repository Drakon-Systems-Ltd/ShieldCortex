/**
 * OpenClaw on-disk / env credential resolve for Memory SOTA capture distill.
 *
 * Pure-ish: fs + env only. No DB. Never logs secret values.
 *
 * Sources (the first whose key, address and model belong together wins; the
 * shared check is pairDistillCredential in capture-distill.mjs):
 *   1. Explicit distill/env API keys (via caller / shared capture-distill)
 *   2. OpenClaw auth.profiles + credentials/auth-profiles
 *   3. models.providers.*.apiKey when it's a plain string
 *   4. Common provider env vars the gateway may already have
 *
 * SecretRefs / 1P dicts are skipped (cannot resolve offline here).
 *
 * An address in OpenClaw's config is where the user wants that provider's
 * requests to go. When it is not a known host of the provider, no credential
 * of that provider is used here, unless an address is set for distill. The same
 * holds for every provider when the config cannot be read in full.
 */

import { existsSync, readFileSync, readdirSync, realpathSync, statSync } from 'fs';
import { homedir } from 'os';
import { basename, join, resolve } from 'path';
import {
  isCustomAddress, isProviderAddress, pairDistillCredential, readDistillSettings, settingText,
} from './capture-distill.mjs';

const PROVIDER_ENV = Object.freeze({
  anthropic: ['ANTHROPIC_API_KEY', 'CLAUDE_API_KEY'],
  openai: ['OPENAI_API_KEY'],
  xai: ['XAI_API_KEY', 'GROK_API_KEY'],
  google: ['GOOGLE_API_KEY', 'GEMINI_API_KEY'],
  openrouter: ['OPENROUTER_API_KEY'],
  deepseek: ['DEEPSEEK_API_KEY'],
});

const CHEAP_MODEL = Object.freeze({
  anthropic: 'claude-haiku-4-5-20251001',
  'claude-cli': 'claude-haiku-4-5-20251001',
  openai: 'gpt-4.1-mini',
  xai: 'grok-4.3',
  google: 'gemini-2.0-flash',
  openrouter: 'openai/gpt-4.1-mini',
  deepseek: 'deepseek-chat',
});

/**
 * @param {{ openclawHome?: string, env?: NodeJS.ProcessEnv, config?: object, shieldConfig?: object }} [opts]
 * `shieldConfig` is ShieldCortex's own config; read from disk when not given.
 * @returns {{ configured: boolean, apiKey?: string, baseUrl?: string, model?: string, source?: string, auth?: string, anthropicAuth?: string, reason?: string }}
 *   reason 'no-fit': credentials were found, but none fits.
 * A `config` that is passed counts as read in full.
 */
export function resolveOpenClawDistillProvider(opts = {}) {
  const env = opts.env || process.env;
  const ocHome = opts.openclawHome || firstNonEmpty(env.OPENCLAW_HOME, join(homedir(), '.openclaw'));
  const oc = opts.config && typeof opts.config === 'object'
    ? opts.config
    : readOpenClawConfig(join(ocHome, 'openclaw.json'), env);

  const preferred = preferredProviders(oc, env);

  const settings = readDistillSettings(env, opts.shieldConfig);
  let found = false;
  for (const [provider, cred, authTag] of credentials(preferred, env, ocHome, oc, settings)) {
    found = true;
    const paired = decorate(provider, cred, oc, authTag, settings);
    if (paired) return paired;
  }
  return found ? { configured: false, reason: 'no-fit' } : { configured: false };
}

/** Every credential in try-order, read only as far as the caller needs. */
function* credentials(preferred, env, ocHome, oc, settings) {
  // At a custom distill address OPENAI_API_KEY comes before an Anthropic key, as
  // in the Claude Code hook: such a host usually speaks the OpenAI format.
  const openaiFirst = isCustomAddress(settings.address)
    && firstNonEmpty(env.OPENAI_API_KEY) && firstNonEmpty(env.ANTHROPIC_API_KEY, env.CLAUDE_API_KEY);
  const envOrder = (ids) => (openaiFirst ? ids.flatMap((id) => (id === 'anthropic' ? ['openai', id] : [id])) : ids);

  // 1) env keys for preferred providers
  for (const provider of envOrder(preferred)) {
    for (const cred of fromProviderEnv(provider, env)) yield [provider, cred, 'openclaw-env'];
  }

  // 2) auth-profiles credential files
  for (const provider of preferred) {
    for (const cred of fromAuthProfiles(ocHome, provider)) yield [provider, cred, 'openclaw-auth-profiles'];
  }

  // 3) plain-string apiKey on models.providers
  for (const provider of preferred) {
    for (const cred of fromModelsProviders(oc, provider)) yield [provider, cred, 'openclaw-models-providers'];
  }

  // 4) any env provider at all
  for (const provider of envOrder(Object.keys(PROVIDER_ENV))) {
    if (preferred.includes(provider)) continue;
    for (const cred of fromProviderEnv(provider, env)) yield [provider, cred, 'openclaw-env-any'];
  }
}

/**
 * Provider try-order from OC config: active primary model family first.
 */
export function preferredProviders(oc = {}, env = process.env) {
  const explicit = firstNonEmpty(env.SHIELDCORTEX_DISTILL_OAUTH_PROVIDER, '');
  if (explicit) {
    return explicit.split(',').map((s) => normalizeProvider(s)).filter(Boolean);
  }

  const chain = [];
  const primary = oc?.agents?.defaults?.model?.primary
    || oc?.agents?.defaults?.model
    || '';
  const primaryStr = typeof primary === 'string' ? primary : (primary?.id || '');
  const fromPrimary = providerFromModelRef(primaryStr);
  if (fromPrimary) chain.push(fromPrimary);

  // auth.profiles order
  const profiles = oc?.auth?.profiles;
  if (profiles && typeof profiles === 'object') {
    for (const meta of Object.values(profiles)) {
      const p = normalizeProvider(meta?.provider);
      if (p && !chain.includes(p)) chain.push(p);
    }
  }

  // models.providers keys
  const prov = oc?.models?.providers;
  if (prov && typeof prov === 'object') {
    for (const k of Object.keys(prov)) {
      const p = normalizeProvider(k);
      if (p && !chain.includes(p)) chain.push(p);
    }
  }

  for (const p of ['anthropic', 'openai', 'xai', 'google', 'openrouter', 'deepseek', 'claude-cli']) {
    if (!chain.includes(p)) chain.push(p);
  }
  return chain;
}

function providerFromModelRef(ref) {
  const s = String(ref || '').toLowerCase();
  if (!s) return '';
  // clawd/claude-opus-5, anthropic/claude-..., openai/gpt-..., xai/grok-...
  if (s.includes('claude') || s.includes('anthropic') || s.startsWith('clawd/')) return 'anthropic';
  if (s.includes('openai') || s.includes('gpt-') || s.includes('codex')) return 'openai';
  if (s.includes('xai') || s.includes('grok')) return 'xai';
  if (s.includes('gemini') || s.includes('google')) return 'google';
  if (s.includes('openrouter')) return 'openrouter';
  if (s.includes('deepseek')) return 'deepseek';
  const head = s.split(/[/:]/)[0];
  return normalizeProvider(head);
}

function normalizeProvider(id) {
  const s = String(id || '').trim().toLowerCase();
  if (!s) return '';
  if (s === 'claude' || s === 'claude-cli' || s === 'clawd') return s === 'claude-cli' ? 'claude-cli' : 'anthropic';
  if (s === 'grok') return 'xai';
  if (s === 'gemini') return 'google';
  return s;
}

/** Each key with the address variable of the same name: X_API_KEY and X_BASE_URL. */
function fromProviderEnv(provider, env) {
  const keys = PROVIDER_ENV[provider] || PROVIDER_ENV[normalizeProvider(provider)] || [];
  return keys
    .map((k) => ({ apiKey: firstNonEmpty(env[k]), envBaseUrl: env[k.replace(/_API_KEY$/, '_BASE_URL')] }))
    .filter((cred) => cred.apiKey);
}

/** The entries for a provider in OpenClaw's config, also under another spelling (`Claude`, `grok`). */
function entriesOf(oc, provider) {
  return Object.entries(oc?.models?.providers || {})
    .filter(([id]) => normalizeProvider(id) === provider)
    .map(([, entry]) => entry);
}

/**
 * Whether the config sets an address for this provider, or for one of its
 * models, that is not a known host of the provider. Only a missing `baseUrl`
 * is no address; a blank one or null is set. A model's address only ever
 * refuses; it is not the address of a request.
 */
function hasOtherAddress(oc, provider) {
  return entriesOf(oc, provider)
    .flatMap((entry) => [entry, ...Object.values(Object(entry?.models))])
    .map((item) => item?.baseUrl)
    .some((address) => address !== undefined && !isProviderAddress(provider, settingText(address)));
}

function fromModelsProviders(oc, provider) {
  // A key given as a reference (SecretRef) is not read. With any other address
  // in the config it still counts as found, like a key written there.
  const reference = (entry) => typeof entry?.apiKey === 'object' && entry.apiKey !== null;
  const other = hasOtherAddress(oc, provider);
  return entriesOf(oc, provider)
    .filter((entry) => firstNonEmpty(entry?.apiKey) || (other && reference(entry)))
    .map((entry) => ({
      apiKey: firstNonEmpty(entry.apiKey),
      // A blank address or null is set, and is no usable address.
      baseUrl: entry.baseUrl === undefined ? '' : settingText(entry.baseUrl, false),
      login: true,
      unclear: reference(entry),
    }));
}

/** A file is a login for `provider` only when its `provider` field or its name says so. */
function isLoginFor(provider, name, raw) {
  if (typeof raw?.provider === 'string' && raw.provider.trim()) return normalizeProvider(raw.provider) === provider;
  const file = name.toLowerCase();
  return file === provider
    || file.startsWith(`${provider}:`)
    || file.startsWith(`${provider}.`)
    || normalizeProvider(file.split(/[:.]/)[0]) === provider;
}

function fromAuthProfiles(ocHome, provider) {
  const dir = join(ocHome, 'credentials', 'auth-profiles');
  const file = join(ocHome, 'credentials', 'auth-profiles.json');
  const candidates = [];

  if (existsSync(file) && statSync(file).isFile()) {
    candidates.push(file);
  }
  if (existsSync(dir) && statSync(dir).isDirectory()) {
    try {
      for (const name of readdirSync(dir)) {
        candidates.push(join(dir, name));
      }
    } catch { /* */ }
  }

  const logins = [];
  for (const p of candidates) {
    if (!existsSync(p) || !statSync(p).isFile()) continue;
    let raw;
    const blocks = [];
    try {
      raw = JSON.parse(readFileSync(p, 'utf-8'), (key, value) => {
        if (value && typeof value === 'object') blocks.push(value);
        return value;
      });
    } catch {
      continue;
    }
    const { token, block } = pickToken(raw);
    if (!token || !isLoginFor(provider, basename(p), raw)) continue;
    // The address is the one next to the key, else the one at the top of the file.
    const baseUrl = addressesIn(block)[0] || addressesIn(raw)[0] || '';
    const mode = String(raw.mode || raw.auth_mode || '').toLowerCase();
    logins.push({
      apiKey: token,
      baseUrl,
      oauth: mode.includes('oauth') || Boolean(raw.accessToken || raw.access_token),
      login: true,
      // Another address or another provider in the file: it is not clear what the
      // key goes with.
      unclear: blocks.flatMap(addressesIn).some((other) => other.replace(/\/+$/, '') !== baseUrl.replace(/\/+$/, ''))
        || blocks.some((other) => firstNonEmpty(other.provider) !== '' && normalizeProvider(other.provider) !== provider),
    });
  }
  return logins;
}

/** Blocks of a login file that can hold the key instead of the file itself. */
const NESTED = Object.freeze(['credentials', 'auth', 'oauth', 'tokens']);

function addressesIn(block) {
  return [settingText(block?.baseUrl), settingText(block?.base_url)].filter(Boolean);
}

/** The key of a login file and the block it is in; {} when there is none. */
function pickToken(raw) {
  if (!raw || typeof raw !== 'object') return {};
  const direct = firstNonEmpty(
    raw.accessToken,
    raw.access_token,
    raw.apiKey,
    raw.api_key,
    raw.token,
    raw.oauthToken,
  );
  if (direct) return { token: direct, block: raw };
  // nested
  for (const k of NESTED) {
    const nested = raw[k];
    if (nested && typeof nested === 'object') {
      const t = firstNonEmpty(
        nested.accessToken,
        nested.access_token,
        nested.apiKey,
        nested.api_key,
        nested.token,
      );
      if (t) return { token: t, block: nested };
    }
  }
  return {};
}

/**
 * The credential with its address and model, or null when they do not fit.
 * `oc` is null when OpenClaw's config could not be read in full.
 */
function decorate(provider, cred, oc, authTag, settings) {
  if (cred.unclear) return null;
  const p = normalizeProvider(provider) || provider;
  if (!settings.address && (!oc || hasOtherAddress(oc, p))) return null;
  // Without the config, the address that goes with a login is not known.
  if (!oc && cred.login) return null;
  // The address stored with the credential, then a known one in OpenClaw's config.
  const configured = settingText(cred.baseUrl, ...entriesOf(oc, p)
    .map((entry) => settingText(entry?.baseUrl))
    .filter((address) => isProviderAddress(p, address)));
  return pairDistillCredential({
    providerId: p,
    apiKey: cred.apiKey,
    // Then the key's own variable. The provider's known address comes last.
    baseUrl: configured || firstNonEmpty(cred.envBaseUrl),
    ownVariable: !configured && Boolean(firstNonEmpty(cred.envBaseUrl)),
    variableAddress: firstNonEmpty(cred.envBaseUrl),
    login: cred.login,
    auth: `${authTag}:${p}`,
    anthropicAuth: cred.oauth ? 'bearer' : undefined,
    defaultModel: CHEAP_MODEL[p],
  }, settings);
}

/**
 * OpenClaw's config, {} when there is none, or null when it cannot be read in
 * full: an address in it could be missed then. OpenClaw itself reads JSON5,
 * follows includes and can be pointed at another file; none of that is done here.
 */
function readOpenClawConfig(path, env) {
  if (usesAnotherConfig(path, env)) return null;
  let text;
  try {
    text = readFileSync(path, 'utf-8');
  } catch (err) {
    return err?.code === 'ENOENT' ? {} : null;
  }
  try {
    let include = false;
    const config = JSON.parse(text, (key, value) => {
      if (key === '$include') include = true;
      return value;
    });
    return config && typeof config === 'object' && !Array.isArray(config) && !include ? config : null;
  } catch {
    return null;
  }
}

/** Whether the environment says that OpenClaw's active config is not the file at `path`. */
function usesAnotherConfig(path, env) {
  const configPath = firstNonEmpty(env.OPENCLAW_CONFIG_PATH);
  const stateDir = firstNonEmpty(env.OPENCLAW_STATE_DIR);
  const named = [configPath, stateDir && join(stateDir, 'openclaw.json')].filter(Boolean);
  if (named.length > 0) return named.some((other) => !isSameFile(other, path));
  const profile = firstNonEmpty(env.OPENCLAW_PROFILE).toLowerCase();
  return profile !== '' && profile !== 'default';
}

function isSameFile(a, b) {
  const [pathA, pathB] = [a, b].map((p) => resolve(p.replace(/^~(?=$|[\\/])/, () => homedir())));
  if (pathA === pathB) return true;
  try {
    return realpathSync(pathA) === realpathSync(pathB);
  } catch {
    return false;
  }
}

function firstNonEmpty(...vals) {
  for (const v of vals) {
    if (typeof v === 'string' && v.trim()) return v.trim();
  }
  return '';
}
