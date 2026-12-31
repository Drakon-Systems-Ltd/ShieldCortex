/**
 * Background distill: a request is sent only when the key, the address and the
 * model belong together. Otherwise nothing is sent, and capture behaves as it
 * does without a provider.
 *
 * Every key is fake and every request goes to a stand-in for fetch.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { callDistillProvider, extractCaptureMemories } from '../../../scripts/lib/capture-distill.mjs';
import { extractSessionMemoriesWithDistill } from '../../../scripts/lib/openclaw-extract.mjs';

const ANT = 'sk-ant-fake-a';
const OAI = 'sk-fake-o';
const PROJ = 'sk-proj-fake-p';
const OR = 'sk-or-fake-r';
const XAI = 'xai-fake-x';
const GOOGLE = 'AIzaFakeG';
const PLAIN = 'fake-plain-key';
const LOGIN = 'fake-claude-login';

const ANT_URL = 'https://api.anthropic.com/v1/messages';
const OAI_URL = 'https://api.openai.com/v1/chat/completions';
const GATEWAY = 'https://gateway.example/v1';
const DEEPSEEK = 'https://api.deepseek.com/v1';
const NOUS = 'https://inference-api.nousresearch.com/v1';
const OR_BASE = 'https://openrouter.ai/api/v1';

// Text from which the built-in patterns make notes too.
const TEXT = [
  'We decided to use PostgreSQL for better JSON support and indexing.',
  'I prefer to always run the build before committing changes to main.',
  'Important: the deploy job runs every 90 days and must be checked.',
  'I learned that the FTS5 tokenizer splits apostrophes into sub-tokens.',
].join(' ');

type Env = Record<string, string>;
type Json = Record<string, unknown>;
interface Sent { url: string; key: string; model: string; redirect?: string; bearer: boolean; body: Json }
interface Outcome { sent: Sent[]; path: string; reason?: string; lines: string[]; notes: number }

let root: string;
let count = 0;
const realFetch = globalThis.fetch;
const realEnv = { HOME: process.env.HOME, SHIELDCORTEX_CONFIG_DIR: process.env.SHIELDCORTEX_CONFIG_DIR };

beforeAll(() => { root = fs.mkdtempSync(path.join(os.tmpdir(), 'distill-pairing-')); });
afterAll(() => { fs.rmSync(root, { recursive: true, force: true }); });

let sent: Sent[];
beforeEach(() => {
  sent = [];
  process.env.HOME = dir();
  process.env.SHIELDCORTEX_CONFIG_DIR = dir();
  globalThis.fetch = (async (input: unknown, init: { headers: Env; body: string; redirect?: string }) => {
    const body = JSON.parse(init.body) as Json;
    const key = init.headers['x-api-key'] ?? init.headers.authorization.replace('Bearer ', '');
    sent.push({ url: String(input), key, model: String(body.model), redirect: init.redirect, bearer: 'authorization' in init.headers, body });
    const memories = JSON.stringify({ memories: [{ title: 'T', content: 'C' }] });
    return new Response(JSON.stringify({ content: [{ text: memories }], choices: [{ message: { content: memories } }] }));
  }) as unknown as typeof fetch;
});
afterEach(() => {
  globalThis.fetch = realFetch;
  for (const [name, value] of Object.entries(realEnv)) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
});

function dir(files: Record<string, unknown> = {}): string {
  const d = path.join(root, String(count += 1));
  fs.mkdirSync(d, { recursive: true });
  for (const [name, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(d, name)), { recursive: true });
    fs.writeFileSync(path.join(d, name), typeof content === 'string' ? content : JSON.stringify(content), { mode: 0o755 });
  }
  return d;
}

const isolated = (env: Env): Env => ({
  HERMES_HOME: dir(), CLAUDE_CONFIG_DIR: dir(), OPENCLAW_HOME: dir(), PYTHON: '/bin/false', ...env,
});

async function hook(env: Env, config: Json = {}, mode?: string): Promise<Outcome> {
  const lines: string[] = [];
  const r = await extractCaptureMemories(TEXT, {
    mode, env: isolated(env), config, log: (line) => { lines.push(line); }, regexExtract: () => [{ title: 'R', content: 'R' }],
  });
  return { sent, path: r.path, reason: r.reason, lines, notes: r.memories.length };
}

/** `file` is the text of openclaw.json, null for no file; then no config is passed. HOME_DIR in a variable is its folder. */
interface OpenClaw { config?: Json; file?: string | null; files?: Record<string, unknown>; shieldConfig?: Json; mode?: string }
const HOME_DIR = '<openclaw home>';
async function openclaw(env: Env, { config = {}, file, files = {}, shieldConfig, mode }: OpenClaw = {}): Promise<Outcome> {
  const lines: string[] = [];
  const openclawHome = dir({
    ...Object.fromEntries(Object.entries(files).map(([n, c]) => [`credentials/auth-profiles/${n}`, c])),
    ...(typeof file === 'string' ? { 'openclaw.json': file } : {}),
  });
  const vars = Object.fromEntries(Object.entries(env).map(([k, v]) => [k, v.replace(HOME_DIR, openclawHome)]));
  const r = await extractSessionMemoriesWithDistill(TEXT, {
    mode, env: isolated(vars), openclawConfig: file === undefined ? config : undefined, shieldConfig, openclawHome,
    log: (line) => { lines.push(line); },
  });
  return { sent, path: r.path, reason: r.reason, lines, notes: r.memories.length };
}

const primary = (model: string, providers: Json = {}): Json => ({
  agents: { defaults: { model: { primary: model } } }, models: { providers },
});
const CLAUDE = primary('anthropic/claude-opus-5-6');
const claudeLogin = (): string => dir({
  '.credentials.json': { claudeAiOauth: { accessToken: LOGIN, expiresAt: Date.now() + 9e6 } },
});
const pool = (id: string, entry: Json): Env => ({
  HERMES_HOME: dir({ 'auth.json': { active_provider: id, credential_pool: { [id]: [entry] } } }),
});
const python = (result: Json): Env => ({
  PYTHON: path.join(dir({ python: `#!/bin/sh\necho '${JSON.stringify({ configured: true, ...result })}'\n` }), 'python'),
});

function expectSent(o: Outcome, url: string, key: string, model: string | RegExp): void {
  expect(o.sent.map((s) => [s.url, s.key])).toEqual([[url, key]]);
  expect(o.sent[0].model).toMatch(model instanceof RegExp ? model : new RegExp(`^${model}$`));
  expect(o.path).toBe('distill');
}
function expectNothing(o: Outcome): void {
  expect(o.sent).toEqual([]);
  expect(o.path).toBe('regex');
}

/** Nothing is sent to any host, the built-in patterns make the notes, and the log says what to set. */
function expectNotUsed(o: Outcome): void {
  expectNothing(o);
  expect(o.notes).toBeGreaterThan(0);
  expect(o.lines).toEqual([expect.stringMatching(/a key was found but not used.*SHIELDCORTEX_DISTILL_BASE_URL/)]);
}

describe('general keys', () => {
  it.each<[string, Env, string, string, RegExp]>([
    ['ANTHROPIC_API_KEY alone goes to api.anthropic.com', { ANTHROPIC_API_KEY: ANT }, ANT_URL, ANT, /^claude/],
    ['OPENAI_BASE_URL (gateway) applies to OPENAI_API_KEY only', { ANTHROPIC_API_KEY: ANT, OPENAI_BASE_URL: GATEWAY }, ANT_URL, ANT, /^claude/],
    ['OPENAI_BASE_URL (known host) applies to OPENAI_API_KEY only', { ANTHROPIC_API_KEY: ANT, OPENAI_BASE_URL: OR_BASE }, ANT_URL, ANT, /^claude/],
    ['the variable names the owner of a key without a known prefix', { ANTHROPIC_API_KEY: PLAIN }, ANT_URL, PLAIN, /^claude/],
    ['OPENAI_API_KEY alone goes to api.openai.com', { OPENAI_API_KEY: OAI }, OAI_URL, OAI, /^gpt-/],
    ['OPENAI_API_KEY comes before ANTHROPIC_API_KEY', { OPENAI_API_KEY: PROJ, ANTHROPIC_API_KEY: ANT }, OAI_URL, PROJ, /^gpt-/],
    ['OPENAI_API_KEY goes to OPENAI_BASE_URL', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: GATEWAY }, `${GATEWAY}/chat/completions`, OAI, /^gpt-/],
    ['OPENAI_BASE_URL may be a regional OpenAI host', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'https://eu.api.openai.com/v1/' }, 'https://eu.api.openai.com/v1/chat/completions', OAI, /^gpt-/],
    ['OPENAI_BASE_URL may be a local http server', { OPENAI_API_KEY: PLAIN, OPENAI_BASE_URL: 'http://127.0.0.1:9/v1' }, 'http://127.0.0.1:9/v1/chat/completions', PLAIN, /^gpt-/],
    ['a local server may take a key with a space', { OPENAI_API_KEY: 'not needed', OPENAI_BASE_URL: 'http://127.0.0.1:9/v1' }, 'http://127.0.0.1:9/v1/chat/completions', 'not needed', /^gpt-/],
    ['an OpenRouter key goes to OPENAI_BASE_URL at OpenRouter', { OPENAI_API_KEY: OR, OPENAI_BASE_URL: OR_BASE }, `${OR_BASE}/chat/completions`, OR, /gpt-/],
    ['an xAI key goes to OPENAI_BASE_URL at xAI', { OPENAI_API_KEY: XAI, OPENAI_BASE_URL: 'https://api.x.ai/v1' }, 'https://api.x.ai/v1/chat/completions', XAI, /^grok/],
    ['OPENAI_API_KEY and OPENAI_BASE_URL are a pair: DeepSeek', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK }, `${DEEPSEEK}/chat/completions`, OAI, /^deepseek/],
    ['OPENAI_API_KEY and OPENAI_BASE_URL are a pair: DeepSeek with its model set', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK, SHIELDCORTEX_DISTILL_MODEL: 'deepseek-chat' }, `${DEEPSEEK}/chat/completions`, OAI, /^deepseek-chat$/],
    ['OPENAI_API_KEY and OPENAI_BASE_URL are a pair: Nous', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: NOUS }, `${NOUS}/chat/completions`, OAI, /./],
    ['OPENAI_API_KEY and OPENAI_BASE_URL are a pair: the format follows the host', { OPENAI_API_KEY: PLAIN, OPENAI_BASE_URL: 'https://api.anthropic.com/v1' }, ANT_URL, PLAIN, /^claude/],
    ['the same key as distill key keeps that pair', { SHIELDCORTEX_DISTILL_API_KEY: OAI, OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK }, `${DEEPSEEK}/chat/completions`, OAI, /^deepseek/],
    ['ANTHROPIC_API_KEY goes to ANTHROPIC_BASE_URL', { ANTHROPIC_API_KEY: ANT, ANTHROPIC_BASE_URL: 'https://gateway.example/anthropic' }, 'https://gateway.example/anthropic/v1/messages', ANT, /^claude/],
    ['ANTHROPIC_BASE_URL applies to ANTHROPIC_API_KEY only', { OPENAI_API_KEY: OAI, ANTHROPIC_BASE_URL: GATEWAY }, OAI_URL, OAI, /^gpt-/],
    ['the next general key is used when the first does not fit', { OPENAI_API_KEY: OR, ANTHROPIC_API_KEY: ANT }, ANT_URL, ANT, /^claude/],
  ])('%s', async (_name, env, url, key, model) => {
    expectSent(await hook(env), url, key, model);
  });

  it.each<[string, Env]>([
    ['an OpenRouter key in OPENAI_API_KEY needs its address', { OPENAI_API_KEY: OR }],
    ['an OpenAI key does not go to another known host', { OPENAI_API_KEY: PROJ, OPENAI_BASE_URL: OR_BASE }],
    ['an OpenAI key does not go to DeepSeek', { OPENAI_API_KEY: PROJ, OPENAI_BASE_URL: DEEPSEEK }],
    ['the distill address does not name the owner of a general key', { OPENAI_API_KEY: OAI, SHIELDCORTEX_DISTILL_BASE_URL: DEEPSEEK }],
    ['the distill address does not name it when OPENAI_BASE_URL is the same', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK, SHIELDCORTEX_DISTILL_BASE_URL: DEEPSEEK }],
    ['ANTHROPIC_BASE_URL does not name the owner of ANTHROPIC_API_KEY', { ANTHROPIC_API_KEY: PLAIN, ANTHROPIC_BASE_URL: DEEPSEEK }],
    ['ANTHROPIC_BASE_URL at another known host does not fit', { ANTHROPIC_API_KEY: ANT, ANTHROPIC_BASE_URL: 'https://api.openai.com/v1' }],
    ['a known host needs https', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'http://api.openai.com/v1' }],
    ['an address that does not parse is not used', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'gateway.example/v1' }],
    ['an address that is not http is not used', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'ftp://gateway.example/v1' }],
    ['an address with a username is not used', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'https://user@gateway.example/v1' }],
    ['an address with a password is not used', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'https://user:pass@gateway.example/v1' }],
  ])('%s', async (_name, env) => {
    expectNothing(await hook(env));
  });

  it.each(['OPENAI_BASE_URL', 'SHIELDCORTEX_DISTILL_BASE_URL'])('at a custom host a known prefix in OPENAI_API_KEY decides the format: %s', async (name) => {
    const o = await hook({ OPENAI_API_KEY: ANT, [name]: GATEWAY });
    expectSent(o, `${GATEWAY}/messages`, ANT, /^claude-/);
    expect(o.sent[0].bearer).toBe(false);
  });

  it('a general key that does not fit is not replaced by a stored login', async () => {
    expectNothing(await hook({ OPENAI_API_KEY: OR, CLAUDE_CONFIG_DIR: claudeLogin() }));
  });
});

describe('the distill address', () => {
  const at = (address: string): Env => ({ SHIELDCORTEX_DISTILL_BASE_URL: address });

  it.each<[string, Env, Json, string, string, RegExp]>([
    ['with both keys, api.anthropic.com gets the Anthropic key', { OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT, ...at('https://api.anthropic.com') }, {}, ANT_URL, ANT, /^claude/],
    ['an address without /v1 gets /v1/messages', { ANTHROPIC_API_KEY: ANT, ...at('https://gateway.example') }, {}, 'https://gateway.example/v1/messages', ANT, /^claude/],
    ['an address with /v1 gets /messages', { ANTHROPIC_API_KEY: ANT, ...at(GATEWAY) }, {}, `${GATEWAY}/messages`, ANT, /^claude/],
    ['/v1 inside the address is not the end of it', { ANTHROPIC_API_KEY: ANT, ...at('https://gateway.example/v1/team') }, {}, 'https://gateway.example/v1/team/v1/messages', ANT, /^claude/],
    ['it comes before OPENAI_BASE_URL', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'https://other.example/v1', ...at(GATEWAY) }, {}, `${GATEWAY}/chat/completions`, OAI, /^gpt-/],
    ['the config file can set it', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'https://other.example/v1' }, { memory: { distill: { baseUrl: GATEWAY } } }, `${GATEWAY}/chat/completions`, OAI, /^gpt-/],
    ['capitals name the same host', { OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT, ...at('https://API.Anthropic.COM') }, {}, ANT_URL, ANT, /^claude/],
    ['a trailing dot names the same host', { OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT, ...at('https://api.anthropic.com./v1') }, {}, 'https://api.anthropic.com./v1/messages', ANT, /^claude/],
    ['a host that only contains a known name is a custom host', { OPENAI_API_KEY: OAI, ...at('https://api.anthropic.com.example/v1') }, {}, 'https://api.anthropic.com.example/v1/chat/completions', OAI, /^gpt-/],
  ])('%s', async (_name, env, config, url, key, model) => {
    expectSent(await hook(env, config), url, key, model);
  });

  it.each<[string, Env, Json]>([
    ['a known host does not get another provider\'s key', { OPENAI_API_KEY: OAI, ...at('https://api.anthropic.com') }, {}],
    ['several trailing dots name the same host', { OPENAI_API_KEY: OAI, ...at('https://api.anthropic.com.../v1') }, {}],
    ['an empty list is no address either', { OPENAI_API_KEY: OAI }, { memory: { distill: { baseUrl: [] } } }],
    ['a config value that is no address is not replaced by another address', { OPENAI_API_KEY: OAI }, { memory: { distill: { baseUrl: { url: GATEWAY } } } }],
  ])('%s', async (_name, env, config) => {
    expectNothing(await hook(env, config));
  });
});

describe('the distill key', () => {
  const KEY = 'SHIELDCORTEX_DISTILL_API_KEY';
  const ADDRESS = 'SHIELDCORTEX_DISTILL_BASE_URL';
  const KNOWN: Array<[string, string, string]> = [
    ['anthropic', 'https://api.anthropic.com', ANT_URL],
    ['openai', 'https://api.openai.com/v1', OAI_URL],
    ['xai', 'https://api.x.ai/v1', 'https://api.x.ai/v1/chat/completions'],
    ['google', 'https://generativelanguage.googleapis.com/v1beta/openai', 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions'],
    ['deepseek', 'https://api.deepseek.com/v1', 'https://api.deepseek.com/v1/chat/completions'],
    ['openrouter', OR_BASE, `${OR_BASE}/chat/completions`],
    ['qwen', 'https://portal.qwen.ai/v1', 'https://portal.qwen.ai/v1/chat/completions'],
    ['minimax', 'https://api.minimax.io/v1', 'https://api.minimax.io/v1/chat/completions'],
    ['minimax', 'https://api.minimaxi.com/v1', 'https://api.minimaxi.com/v1/chat/completions'],
    ['nous', 'https://inference-api.nousresearch.com/v1', 'https://inference-api.nousresearch.com/v1/chat/completions'],
  ];

  it.each(KNOWN)('goes with the distill address: %s at %s', async (_id, address, url) => {
    expectSent(await hook({ [KEY]: PLAIN, [ADDRESS]: address, OPENAI_API_KEY: OAI }), url, PLAIN, /./);
  });

  it.each<[string, Env, Json, string, string]>([
    ['a custom host takes any key', { [KEY]: PLAIN, [ADDRESS]: GATEWAY }, {}, `${GATEWAY}/chat/completions`, PLAIN],
    ['key and address can come from the config file', {}, { memory: { distill: { apiKey: PLAIN, baseUrl: GATEWAY } } }, `${GATEWAY}/chat/completions`, PLAIN],
    ['autoMemory.distillApiKey is a distill key', { OPENAI_API_KEY: OAI }, { autoMemory: { distillApiKey: ANT } }, ANT_URL, ANT],
    ['memory.distill.apiKey comes before the general keys', { OPENAI_API_KEY: OAI }, { memory: { distill: { apiKey: ANT } } }, ANT_URL, ANT],
    ['without an address, a known prefix names it: anthropic', { [KEY]: ANT, OPENAI_BASE_URL: GATEWAY }, {}, ANT_URL, ANT],
    ['without an address, a known prefix names it: openrouter', { [KEY]: OR }, {}, `${OR_BASE}/chat/completions`, OR],
    ['without an address, a known prefix names it: xai', { [KEY]: XAI }, {}, 'https://api.x.ai/v1/chat/completions', XAI],
    ['without an address, a known prefix names it: google', { [KEY]: GOOGLE }, {}, 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions', GOOGLE],
    ['without an address, another sk- key goes to api.openai.com', { [KEY]: OAI }, {}, OAI_URL, OAI],
    ['the same key as OPENAI_API_KEY uses OPENAI_BASE_URL', { [KEY]: OAI, OPENAI_API_KEY: OAI, OPENAI_BASE_URL: GATEWAY }, {}, `${GATEWAY}/chat/completions`, OAI],
  ])('%s', async (_name, env, config, url, key) => {
    expectSent(await hook(env, config), url, key, /./);
  });

  it.each<[string, Env]>([
    ['prefix and known host must not differ', { [KEY]: ANT, [ADDRESS]: 'https://api.openai.com/v1' }],
    ['another sk- key needs an address when OPENAI_BASE_URL is set', { [KEY]: OAI, OPENAI_BASE_URL: GATEWAY }],
    ['a key without any known shape needs an address', { [KEY]: PLAIN }],
  ])('decides alone: %s', async (_name, env) => {
    expectNothing(await hook({ ...env, ANTHROPIC_API_KEY: ANT, CLAUDE_CONFIG_DIR: claudeLogin() }));
  });
});

describe('a distill key in the config file that is not text', () => {
  it.each<[string, Json]>([
    ['is not replaced by a general key', { memory: { distill: { apiKey: { source: 'env', id: 'X' } } } }],
    ['is not replaced by another distill key', { memory: { distill: { apiKey: 7 } }, autoMemory: { distillApiKey: ANT } }],
    ['does not go to a custom host', { memory: { distill: { apiKey: 7, baseUrl: GATEWAY } } }],
  ])('%s', async (_name, config) => {
    expectNothing(await hook({ OPENAI_API_KEY: OAI }, config));
    expectNothing(await openclaw({ OPENAI_API_KEY: OAI }, { shieldConfig: config }));
  });
});

describe('stored logins', () => {
  it.each<[string, () => Env, string, string, RegExp]>([
    ['the Claude login goes to api.anthropic.com', () => ({}), ANT_URL, LOGIN, /^claude/],
    ['OPENAI_BASE_URL does not apply to the Claude login', () => ({ OPENAI_BASE_URL: GATEWAY }), ANT_URL, LOGIN, /^claude/],
    ['ANTHROPIC_BASE_URL does not apply to the Claude login', () => ({ ANTHROPIC_BASE_URL: GATEWAY }), ANT_URL, LOGIN, /^claude/],
    ['the Claude login may use the distill address at its own host', () => ({ SHIELDCORTEX_DISTILL_BASE_URL: 'https://api.anthropic.com/v1' }), ANT_URL, LOGIN, /^claude/],
    ['a login that does not fit the model is not used', () => ({ ...pool('xai', { api_key: XAI }), SHIELDCORTEX_DISTILL_MODEL: 'claude-opus-5-6' }), ANT_URL, LOGIN, /^claude-opus-5-6$/],
    ['a provider without a known address is not used', () => pool('zai', { api_key: PLAIN }), ANT_URL, LOGIN, /^claude/],
  ])('%s', async (_name, env, url, key, model) => {
    expectSent(await hook({ CLAUDE_CONFIG_DIR: claudeLogin(), ...env() }), url, key, model);
  });

  it.each(['https://gateway.example/v1', 'https://api.anthropic.com.example', 'https://api.openai.com/v1'])(
    'the Claude login does not go to a distill address at %s', async (address) => {
      expectNothing(await hook({ CLAUDE_CONFIG_DIR: claudeLogin(), SHIELDCORTEX_DISTILL_BASE_URL: address }));
    });

  it.each<[string, string, string, RegExp]>([
    ['anthropic', ANT, ANT_URL, /^claude/],
    ['openai-api', OAI, OAI_URL, /^gpt-/],
    ['openai-codex', PLAIN, 'https://chatgpt.com/backend-api/codex/chat/completions', /^gpt-/],
    ['xai', XAI, 'https://api.x.ai/v1/chat/completions', /^grok/],
    ['gemini', GOOGLE, 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions', /^gemini/],
    ['deepseek', OAI, 'https://api.deepseek.com/v1/chat/completions', /^deepseek/],
    ['openrouter', OR, `${OR_BASE}/chat/completions`, /gpt-/],
    ['qwen-oauth', PLAIN, 'https://portal.qwen.ai/v1/chat/completions', /^qwen/],
    ['minimax-oauth', PLAIN, 'https://api.minimax.io/v1/chat/completions', /^MiniMax/],
    ['nous', PLAIN, 'https://inference-api.nousresearch.com/v1/chat/completions', /./],
  ])('a Hermes pool entry without an address goes to its provider: %s', async (id, key, url, model) => {
    expectSent(await hook(pool(id, { api_key: key })), url, key, model);
  });

  it.each<[string, () => Env, string]>([
    ['a Hermes pool entry goes to the address stored with it', () => pool('zai', { api_key: PLAIN, base_url: GATEWAY }), PLAIN],
    ['a known provider may have its own address stored', () => pool('openai-api', { api_key: OAI, base_url: GATEWAY }), OAI],
    ['a stored address may be the distill address', () => ({ ...pool('zai', { api_key: PLAIN, base_url: GATEWAY }), SHIELDCORTEX_DISTILL_BASE_URL: GATEWAY }), PLAIN],
    ['Hermes provider tokens go to the address stored with them', () => ({ HERMES_HOME: dir({ 'auth.json': { active_provider: 'xai', providers: { 'xai-oauth': { tokens: { access_token: PLAIN }, base_url: GATEWAY } } } }) }), PLAIN],
    ['a Hermes result goes to its own address', () => ({ ...python({ apiKey: PLAIN, baseUrl: GATEWAY }), SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'zai' }), PLAIN],
  ])('%s', async (_name, env, key) => {
    expectSent(await hook(env()), `${GATEWAY}/chat/completions`, key, /./);
  });

  // Hermes's openai-api is OPENAI_API_KEY with OPENAI_BASE_URL.
  it.each<[string, () => Env, string, string, RegExp]>([
    ['pool entry at DeepSeek', () => pool('openai-api', { api_key: OAI, base_url: DEEPSEEK }), DEEPSEEK, OAI, /^deepseek/],
    ['result at DeepSeek', () => ({ ...python({ provider: 'openai-api', apiKey: OAI, baseUrl: DEEPSEEK }), SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'openai-api' }), DEEPSEEK, OAI, /^deepseek/],
    ['pool entry at Nous', () => pool('openai-api', { api_key: OAI, base_url: NOUS }), NOUS, OAI, /./],
    ['OpenRouter key at OpenRouter', () => pool('openai-api', { api_key: OR, base_url: OR_BASE }), OR_BASE, OR, /gpt-/],
  ])('key and address of openai-api in Hermes are a pair: %s', async (_name, env, base, key, model) => {
    expectSent(await hook(env()), `${base}/chat/completions`, key, model);
  });

  it('a login labelled OpenAI is sent in OpenAI format to a custom host', async () => {
    const o = await hook(pool('openai-api', { api_key: ANT, base_url: GATEWAY }));
    expectSent(o, `${GATEWAY}/chat/completions`, ANT, /^gpt-/);
    expect(o.sent[0].bearer).toBe(true);
  });

  it.each<[string, () => Env]>([
    ['an OpenAI key at DeepSeek', () => pool('openai-api', { api_key: PROJ, base_url: DEEPSEEK })],
    ['openai-codex at DeepSeek', () => pool('openai-codex', { api_key: OAI, base_url: DEEPSEEK })],
    ['a distill address', () => ({ ...pool('openai-api', { api_key: OAI, base_url: DEEPSEEK }), SHIELDCORTEX_DISTILL_BASE_URL: DEEPSEEK })],
  ])('that pair does not cover %s', async (_name, env) => {
    expectNothing(await hook(env()));
  });

  it('a login may use a distill address at another known host of its provider', async () => {
    const env = { ...pool('openai-api', { api_key: OAI }), SHIELDCORTEX_DISTILL_BASE_URL: 'https://eu.api.openai.com/v1' };
    expectSent(await hook(env), 'https://eu.api.openai.com/v1/chat/completions', OAI, /^gpt-/);
  });

  it('a Hermes result without an address goes to its provider', async () => {
    const env = { ...python({ apiKey: `${XAI} `, baseUrl: '' }), SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'xai' };
    expectSent(await hook(env), 'https://api.x.ai/v1/chat/completions', XAI, /^grok/);
  });

  it.each<[string, () => Env]>([
    ['a Hermes pool entry without a known address', () => pool('zai', { api_key: PLAIN })],
    ['a Hermes result without a known address', () => ({ ...python({ apiKey: PLAIN, baseUrl: '' }), SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'zai' })],
    ['a Hermes result that names another provider', () => ({ ...python({ provider: 'zai', apiKey: PLAIN, baseUrl: '' }), SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'anthropic' })],
    ['a stored address that is not text', () => pool('openai-api', { api_key: OAI, base_url: { url: GATEWAY } })],
    ['a provider id that only contains a known name', () => pool('my-openai-proxy', { api_key: PLAIN })],
    ['a stored address at another provider\'s host', () => pool('openai-api', { api_key: PROJ, base_url: OR_BASE })],
  ])('nothing is sent for %s', async (_name, env) => {
    expectNothing(await hook(env()));
  });
});

describe('the model', () => {
  const model = (id: string): Env => ({ SHIELDCORTEX_DISTILL_MODEL: id });

  it.each<[string, Env, string, string, string]>([
    ['a model of the same owner is used', { ANTHROPIC_API_KEY: ANT, ...model('claude-opus-5-6') }, ANT_URL, ANT, 'claude-opus-5-6'],
    ['the key that fits the model is used', { OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT, ...model('claude-opus-5-6') }, ANT_URL, ANT, 'claude-opus-5-6'],
    ['an OpenAI model keeps the OpenAI key', { OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT, ...model('o3-mini') }, OAI_URL, OAI, 'o3-mini'],
    ['a custom host takes any model', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: GATEWAY, ...model('claude-opus-5-6') }, `${GATEWAY}/chat/completions`, OAI, 'claude-opus-5-6'],
    ['OpenRouter takes any model', { OPENAI_API_KEY: OR, OPENAI_BASE_URL: OR_BASE, ...model('grok-4.3') }, `${OR_BASE}/chat/completions`, OR, 'grok-4.3'],
    ['Qwen takes any model', { SHIELDCORTEX_DISTILL_API_KEY: PLAIN, SHIELDCORTEX_DISTILL_BASE_URL: 'https://portal.qwen.ai/v1', ...model('deepseek-chat') }, 'https://portal.qwen.ai/v1/chat/completions', PLAIN, 'deepseek-chat'],
    ['an id with a slash has no known owner', { OPENAI_API_KEY: OAI, ...model('team/claude-x') }, OAI_URL, OAI, 'team/claude-x'],
    ['an id without a known owner is used', { OPENAI_API_KEY: OAI, ...model('ft-7') }, OAI_URL, OAI, 'ft-7'],
  ])('%s', async (_name, env, url, key, id) => {
    expectSent(await hook(env), url, key, id);
  });

  it.each<[string, Env, Json]>([
    ['a Claude model at OpenAI', { OPENAI_API_KEY: OAI, ...model('claude-opus-5-6') }, {}],
    ['an OpenAI model at Anthropic', { ANTHROPIC_API_KEY: ANT, ...model('gpt-6') }, {}],
    ['an OpenAI model at Anthropic, from the config file', { ANTHROPIC_API_KEY: ANT }, { memory: { distill: { model: 'GPT-6' } } }],
    ['a Qwen model at OpenAI', { OPENAI_API_KEY: OAI, ...model('qwen3-coder-flash') }, {}],
    ['a model setting that is not text', { OPENAI_API_KEY: OAI }, { memory: { distill: { model: { id: 'gpt-6' } } } }],
    ['a Gemini model with an Anthropic distill key', { SHIELDCORTEX_DISTILL_API_KEY: ANT, ...model('gemini-3') }, {}],
  ])('nothing is sent for %s', async (_name, env, config) => {
    expectNothing(await hook(env, config));
  });
});

describe('OpenClaw', () => {
  const BOTH = { OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT };

  it.each<[string, Env, OpenClaw, string, string, RegExp]>([
    ['Claude primary, Anthropic key', { ANTHROPIC_API_KEY: ANT }, { config: CLAUDE }, ANT_URL, ANT, /^claude/],
    ['Claude primary, both keys', BOTH, { config: CLAUDE }, ANT_URL, ANT, /^claude/],
    ['OpenAI primary, both keys', BOTH, { config: primary('openai/gpt-6') }, OAI_URL, OAI, /^gpt-/],
    ['Claude primary, both keys, distill address at Anthropic', { ...BOTH, SHIELDCORTEX_DISTILL_BASE_URL: 'https://api.anthropic.com' }, { config: CLAUDE }, ANT_URL, ANT, /^claude/],
    ['OpenAI primary, both keys, distill address at Anthropic', { ...BOTH, SHIELDCORTEX_DISTILL_BASE_URL: 'https://api.anthropic.com' }, { config: primary('openai/gpt-6') }, ANT_URL, ANT, /^claude/],
    ['Claude primary, only an OpenAI login file', {}, { config: CLAUDE, files: { 'openai:default.json': { provider: 'openai', apiKey: OAI } } }, OAI_URL, OAI, /^gpt-/],
    ['a login file named after its provider', {}, { config: CLAUDE, files: { 'anthropic:default.json': { apiKey: ANT } } }, ANT_URL, ANT, /^claude/],
    ['the provider field names the owner before the file name', {}, { config: CLAUDE, files: { 'anthropic.json': { provider: 'xai', apiKey: XAI } } }, 'https://api.x.ai/v1/chat/completions', XAI, /^grok/],
    ['xAI environment key', { XAI_API_KEY: XAI }, { config: primary('xai/grok-5') }, 'https://api.x.ai/v1/chat/completions', XAI, /^grok/],
    ['Google environment key', { GEMINI_API_KEY: GOOGLE }, { config: primary('google/gemini-3') }, 'https://generativelanguage.googleapis.com/v1beta/openai/chat/completions', GOOGLE, /^gemini/],
    ['OpenRouter environment key', { OPENROUTER_API_KEY: OR }, { config: primary('openrouter/auto') }, `${OR_BASE}/chat/completions`, OR, /gpt-/],
    ['DeepSeek environment key', { DEEPSEEK_API_KEY: OAI }, { config: primary('deepseek/deepseek-chat') }, 'https://api.deepseek.com/v1/chat/completions', OAI, /^deepseek/],
    ['OPENAI_BASE_URL applies to OPENAI_API_KEY', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: GATEWAY }, {}, `${GATEWAY}/chat/completions`, OAI, /^gpt-/],
    ['OPENAI_API_KEY and OPENAI_BASE_URL are a pair: DeepSeek', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK }, {}, `${DEEPSEEK}/chat/completions`, OAI, /^deepseek/],
    ['OPENAI_API_KEY and OPENAI_BASE_URL are a pair: Nous', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: NOUS }, {}, `${NOUS}/chat/completions`, OAI, /./],
    ['OPENAI_BASE_URL does not apply to ANTHROPIC_API_KEY', { ANTHROPIC_API_KEY: ANT, OPENAI_BASE_URL: GATEWAY }, { config: CLAUDE }, ANT_URL, ANT, /^claude/],
    ['ANTHROPIC_BASE_URL applies to ANTHROPIC_API_KEY', { ANTHROPIC_API_KEY: ANT, ANTHROPIC_BASE_URL: GATEWAY }, { config: CLAUDE }, `${GATEWAY}/messages`, ANT, /^claude/],
    ['an address in a nested block of a login file', {}, { files: { 'openai.json': { credentials: { token: PLAIN, baseUrl: GATEWAY } } } }, `${GATEWAY}/chat/completions`, PLAIN, /^gpt-/],
    ['an OpenClaw config key at a regional distill address', { SHIELDCORTEX_DISTILL_BASE_URL: 'https://eu.api.openai.com/v1' }, { config: primary('openai/gpt-6', { openai: { apiKey: OAI } }) }, 'https://eu.api.openai.com/v1/chat/completions', OAI, /^gpt-/],
    ['a distill key comes before OpenClaw credentials', { ...BOTH, SHIELDCORTEX_DISTILL_API_KEY: XAI, SHIELDCORTEX_DISTILL_MODEL: 'grok-9' }, { config: CLAUDE }, 'https://api.x.ai/v1/chat/completions', XAI, /^grok-9$/],
    ['the distill address in the ShieldCortex config applies', { OPENAI_API_KEY: OAI }, { shieldConfig: { memory: { distill: { baseUrl: GATEWAY } } } }, `${GATEWAY}/chat/completions`, OAI, /^gpt-/],
    ['a distill model is used with the key it fits', { ...BOTH, SHIELDCORTEX_DISTILL_MODEL: 'gpt-6' }, { config: CLAUDE }, OAI_URL, OAI, /^gpt-6$/],
  ])('%s', async (_name, env, options, url, key, model) => {
    expectSent(await openclaw(env, options), url, key, model);
  });

  const CUSTOM = { SHIELDCORTEX_DISTILL_BASE_URL: GATEWAY };
  it.each<[string, Env, OpenClaw, string, string]>([
    ['Claude primary, both keys', BOTH, { config: CLAUDE }, 'chat/completions', OAI],
    ['no config, both keys', BOTH, {}, 'chat/completions', OAI],
    ['only the Anthropic key is preferred, both keys', { ...BOTH, SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'anthropic' }, {}, 'chat/completions', OAI],
    ['Claude primary, the Anthropic key in CLAUDE_API_KEY', { OPENAI_API_KEY: OAI, CLAUDE_API_KEY: ANT }, { config: CLAUDE }, 'chat/completions', OAI],
    ['Claude primary, only the Anthropic key', { ANTHROPIC_API_KEY: ANT }, { config: CLAUDE }, 'messages', ANT],
    ['xAI primary, all keys', { ...BOTH, XAI_API_KEY: XAI }, { config: primary('xai/grok-5') }, 'chat/completions', XAI],
  ])('at a custom distill address OPENAI_API_KEY comes before an Anthropic key: %s', async (_name, env, options, route, key) => {
    expectSent(await openclaw({ ...env, ...CUSTOM }, options), `${GATEWAY}/${route}`, key, /./);
  });

  // A file with more than one block: the key goes with the address next to it, else with the one at the top.
  it.each<[string, Json]>([
    ['the address at the top', { baseUrl: GATEWAY, credentials: { token: PLAIN } }],
    ['the same address in both places', { baseUrl: `${GATEWAY}/`, credentials: { token: PLAIN, baseUrl: GATEWAY } }],
  ])('a nested key of a login file goes with %s', async (_name, file) => {
    expectSent(await openclaw({}, { files: { 'openai.json': file } }), `${GATEWAY}/chat/completions`, PLAIN, /^gpt-/);
  });
  it.each<[string, Env, Json]>([
    ['key at the top', {}, { apiKey: PROJ, tokens: { access_token: PLAIN, baseUrl: GATEWAY } }],
    ['key at the top, that address as distill address', CUSTOM, { apiKey: PROJ, tokens: { access_token: PLAIN, baseUrl: GATEWAY } }],
    ['key in the first of two blocks', {}, { credentials: { token: PROJ }, tokens: { access_token: PLAIN, baseUrl: GATEWAY } }],
    ['another address in a list further down', {}, { apiKey: PROJ, profiles: { all: [{ token: PLAIN, base_url: GATEWAY }] } }],
    ['two addresses at the top', {}, { baseUrl: GATEWAY, base_url: 'https://other.example/v1', credentials: { token: PLAIN, baseUrl: GATEWAY } }],
    ['another provider next to the key', {}, { credentials: { token: PLAIN, provider: 'anthropic' } }],
    ['another provider in another block', {}, { credentials: { token: PLAIN }, auth: { provider: 'anthropic' } }],
    ['key and address in one block, another address at the top', {}, { baseUrl: 'https://other.example/v1', credentials: { token: PLAIN, baseUrl: GATEWAY } }],
  ])('a login file that does not say clearly what the key goes with is not used: %s', async (_name, env, file) => {
    expectNotUsed(await openclaw(env, { files: { 'openai.json': file } }));
  });

  // Each source of an OpenClaw key, and each place where the user can set a model.
  const SOURCES: Array<[string, Env, OpenClaw]> = [
    ['environment key', { ANTHROPIC_API_KEY: ANT }, { config: CLAUDE }],
    ['login file', {}, { config: CLAUDE, files: { 'anthropic:default.json': { apiKey: ANT } } }],
    ['OpenClaw config key', {}, { config: primary('anthropic/claude-opus-5-6', { anthropic: { apiKey: ANT } }) }],
  ];
  it.each(SOURCES)('SHIELDCORTEX_DISTILL_MODEL is the model that is sent: %s', async (_name, env, options) => {
    expectSent(await openclaw({ ...env, SHIELDCORTEX_DISTILL_MODEL: 'claude-own-1' }, options), ANT_URL, ANT, 'claude-own-1');
  });
  it.each(SOURCES)('memory.distill.model is the model that is sent: %s', async (_name, env, options) => {
    process.env.SHIELDCORTEX_CONFIG_DIR = dir({ 'config.json': { memory: { distill: { model: 'claude-own-2' } } } });
    expectSent(await openclaw(env, options), ANT_URL, ANT, 'claude-own-2');
  });

  it.each<[string, Env, OpenClaw]>([
    ['an OpenAI key at DeepSeek', { OPENAI_API_KEY: PROJ, OPENAI_BASE_URL: DEEPSEEK }, {}],
    ['a general key when the OpenClaw config has the address', { OPENAI_API_KEY: OAI }, { config: primary('openai/gpt-6', { openai: { baseUrl: DEEPSEEK } }) }],
    ['a general key when OPENAI_BASE_URL is not the address used', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK }, { config: primary('openai/gpt-6', { openai: { baseUrl: DEEPSEEK } }) }],
    ['a general key when the distill settings have the address', { OPENAI_API_KEY: OAI }, { shieldConfig: { memory: { distill: { baseUrl: DEEPSEEK } } } }],
  ])('nothing is sent for %s', async (_name, env, options) => {
    expectNothing(await openclaw(env, options));
  });

  it('without OpenClaw credentials, the Claude login is used', async () => {
    expectSent(await openclaw({ CLAUDE_CONFIG_DIR: claudeLogin() }, { config: CLAUDE }), ANT_URL, LOGIN, /^claude/);
  });

  it('the ShieldCortex config file is read when none is passed', async () => {
    process.env.SHIELDCORTEX_CONFIG_DIR = dir({ 'config.json': { memory: { distill: { baseUrl: GATEWAY } } } });
    expectSent(await openclaw({ OPENAI_API_KEY: OAI }), `${GATEWAY}/chat/completions`, OAI, /^gpt-/);
  });

  it.each<[string, OpenClaw]>([
    ['a login file of a provider without a known address', { config: primary('zai/glm-5'), files: { 'zai:default.json': { provider: 'zai', apiKey: PLAIN } } }],
    ['a config key of a provider without a known address', { config: primary('zai/glm-5', { zai: { apiKey: PLAIN } }) }],
    ['an OpenAI login file with a plain key at DeepSeek', { files: { 'openai.json': { apiKey: OAI, baseUrl: DEEPSEEK } } }],
    ['a login file that names no provider', { config: CLAUDE, files: { 'work.json': { apiKey: PLAIN } } }],
  ])('nothing is sent for %s', async (_name, options) => {
    expectNothing(await openclaw({}, options));
  });

  it('OpenClaw credentials that do not fit are not replaced by the Claude login', async () => {
    const files = { 'zai:default.json': { provider: 'zai', apiKey: PLAIN } };
    expectNothing(await openclaw({ CLAUDE_CONFIG_DIR: claudeLogin() }, { config: primary('zai/glm-5'), files }));
  });

  it('a stored login does not go to a distill address at another host', async () => {
    const files = { 'openai:default.json': { provider: 'openai', apiKey: OAI } };
    expectNothing(await openclaw({ SHIELDCORTEX_DISTILL_BASE_URL: GATEWAY }, { files }));
  });
});

describe('an address in the OpenClaw config', () => {
  const OFFICIAL = 'https://api.openai.com/v1';
  const LOGIN_FILE = { provider: 'openai', apiKey: OAI };
  const FOLDER = { 'openai:default.json': LOGIN_FILE };
  const SINGLE = { '../auth-profiles.json': LOGIN_FILE };
  const DISTILL = { SHIELDCORTEX_DISTILL_BASE_URL: GATEWAY };
  const entry = (block: Json, id = 'openai'): Json => primary('openai/gpt-6', { [id]: block });

  it.each<[string, Env, OpenClaw]>([
    ['environment key, no entry', { OPENAI_API_KEY: OAI }, {}],
    ['environment key, official address', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: OFFICIAL }) }],
    ['environment key, official address before OPENAI_BASE_URL', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: GATEWAY }, { config: entry({ baseUrl: OFFICIAL }) }],
    ['login file in the folder, no entry', {}, { files: FOLDER }],
    ['login file in the folder, official address', {}, { files: FOLDER, config: entry({ baseUrl: OFFICIAL }) }],
    ['auth-profiles.json, no entry', {}, { files: SINGLE }],
    ['auth-profiles.json, official address', {}, { files: SINGLE, config: entry({ baseUrl: OFFICIAL }) }],
    ['own key of the entry, official address', {}, { config: entry({ baseUrl: OFFICIAL, apiKey: OAI }) }],
    ['own key of an entry in capitals', {}, { config: entry({ baseUrl: OFFICIAL, apiKey: OAI }, 'OpenAI') }],
  ])('the official address is used: %s', async (_name, env, options) => {
    expectSent(await openclaw(env, options), OAI_URL, OAI, /^gpt-/);
  });

  it.each<[string, Env, OpenClaw]>([
    ['OPENAI_API_KEY', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: GATEWAY }) }],
    ['ANTHROPIC_API_KEY', { ANTHROPIC_API_KEY: ANT }, { config: entry({ baseUrl: GATEWAY }, 'anthropic') }],
    ['OPENAI_API_KEY with OPENAI_BASE_URL', { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: 'https://other.example/v1' }, { config: entry({ baseUrl: GATEWAY }) }],
    ['login file in the folder', {}, { files: FOLDER, config: entry({ baseUrl: GATEWAY }) }],
    ['auth-profiles.json', {}, { files: SINGLE, config: entry({ baseUrl: GATEWAY }) }],
    ['own key of the entry', {}, { config: entry({ baseUrl: GATEWAY, apiKey: OAI }) }],
    ['known host of another company', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: DEEPSEEK }) }],
    ['known host without https', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: 'http://api.openai.com/v1' }) }],
    ['entry named by an alias', { XAI_API_KEY: XAI }, { config: entry({ baseUrl: GATEWAY }, 'grok') }],
    ['one of two entries', { XAI_API_KEY: XAI }, { config: primary('xai/grok-5', { xai: { baseUrl: 'https://api.x.ai/v1' }, Grok: { baseUrl: GATEWAY } }) }],
    ['address that is not text', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: { source: 'env' } }) }],
    ['address that does not parse', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: 'gateway' }) }],
    ['blank address', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: '' }) }],
    ['address of spaces', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: '  ' }) }],
    ['null address', { OPENAI_API_KEY: OAI }, { config: entry({ baseUrl: null }) }],
    ['blank address on a model', { OPENAI_API_KEY: OAI }, { config: entry({ models: [{ id: 'other', baseUrl: '' }] }) }],
    ['null address on a model', { OPENAI_API_KEY: OAI }, { config: entry({ models: [{ id: 'other', baseUrl: null }] }) }],
    ['key given as a reference', {}, { config: entry({ baseUrl: GATEWAY, apiKey: { source: 'env', id: 'X' } }) }],
    ['provider without a known host', {}, { config: primary('zai/glm-5', { zai: { baseUrl: GATEWAY, apiKey: PLAIN } }) }],
  ])('any other address means no request to any host: %s', async (_name, env, options) => {
    expectNotUsed(await openclaw({ CLAUDE_CONFIG_DIR: claudeLogin(), ...env }, options));
  });

  it('any other address on one model means no request to any host, whichever model is in use', async () => {
    const models = (baseUrl: string) => [{ id: 'gpt-6' }, { id: 'other', baseUrl }];
    for (const own of [{}, { baseUrl: OFFICIAL }]) {
      const o = await openclaw({ OPENAI_API_KEY: OAI }, { config: entry({ ...own, models: models(GATEWAY) }) });
      expectNotUsed(o);
    }
    expectSent(await openclaw({ OPENAI_API_KEY: OAI }, { config: entry({ models: models(OFFICIAL) }) }), OAI_URL, OAI, /^gpt-/);
  });

  it.each<[string, unknown]>([['text', 'gpt-6'], ['null', null], ['a list with other items', [null, 'gpt-6', 7]]])(
    'a models value of another shape changes nothing: %s', async (_name, models) => {
      expectSent(await openclaw({ OPENAI_API_KEY: OAI }, { config: entry({ models }) }), OAI_URL, OAI, /^gpt-/);
    });

  it('a key given as a reference next to the official address leaves the Claude login in use', async () => {
    const o = await openclaw({ CLAUDE_CONFIG_DIR: claudeLogin() }, { config: entry({ baseUrl: OFFICIAL, apiKey: { source: 'env', id: 'X' } }) });
    expectSent(o, ANT_URL, LOGIN, /^claude/);
  });

  it('a key that its own variable pairs with another known company does not go to the official address', async () => {
    const options = { config: entry({ baseUrl: OFFICIAL }) };
    expectNotUsed(await openclaw({ OPENAI_API_KEY: OAI, OPENAI_BASE_URL: DEEPSEEK }, options));
    expectSent(await openclaw({ OPENAI_API_KEY: PROJ, OPENAI_BASE_URL: DEEPSEEK }, options), OAI_URL, PROJ, /^gpt-/);
  });

  it.each(['http://api.deepseek.com/v1', 'https://user@api.deepseek.com/v1', 'api.deepseek.com/v1'])(
    'nor when its own variable holds an address that cannot be used: %s', async (address) => {
      expectNotUsed(await openclaw({ OPENAI_API_KEY: OAI, OPENAI_BASE_URL: address }, { config: entry({ baseUrl: OFFICIAL }) }));
    });

  it('counts for its own provider only', async () => {
    const o = await openclaw({ OPENAI_API_KEY: OAI, ANTHROPIC_API_KEY: ANT }, { config: entry({ baseUrl: GATEWAY }) });
    expectSent(o, ANT_URL, ANT, /^claude/);
  });

  it.each<[string, () => Promise<Outcome>]>([
    ['hook, variable', () => hook({ OPENAI_API_KEY: OAI, ...DISTILL })],
    ['hook, config file', () => hook({ OPENAI_API_KEY: OAI }, { memory: { distill: { baseUrl: GATEWAY } } })],
    ['OpenClaw, variable', () => openclaw({ OPENAI_API_KEY: OAI, ...DISTILL })],
    ['OpenClaw, config file', () => openclaw({ OPENAI_API_KEY: OAI }, { shieldConfig: { memory: { distill: { baseUrl: GATEWAY } } } })],
    ['OpenClaw, variable, other address in the entry', () => openclaw({ OPENAI_API_KEY: OAI, ...DISTILL }, { config: entry({ baseUrl: 'https://other.example/v1' }) })],
    ['OpenClaw, config file, other address in the entry', () => openclaw({ OPENAI_API_KEY: OAI }, {
      config: entry({ baseUrl: 'https://other.example/v1' }), shieldConfig: { memory: { distill: { baseUrl: GATEWAY } } },
    })],
    ['OpenClaw, own key of an entry with the same address', () => openclaw(DISTILL, { config: entry({ baseUrl: GATEWAY, apiKey: OAI }) })],
  ])('the distill address is used: %s', async (_name, run) => {
    expectSent(await run(), `${GATEWAY}/chat/completions`, OAI, /^gpt-/);
  });

  it.each<[string, Env, OpenClaw]>([
    ['a key of a known owner, distill address at another known company', { OPENAI_API_KEY: PROJ, SHIELDCORTEX_DISTILL_BASE_URL: DEEPSEEK }, {}],
    ['a login file, distill address in the entry', DISTILL, { files: FOLDER, config: entry({ baseUrl: GATEWAY }) }],
    ['own key of the entry, distill address on a model', DISTILL, { config: entry({ apiKey: OAI, models: [{ id: 'gpt-6', baseUrl: GATEWAY }] }) }],
    ['own key of the entry, blank address in the entry', { SHIELDCORTEX_DISTILL_BASE_URL: OFFICIAL }, { config: entry({ baseUrl: '', apiKey: OAI }) }],
    ['own key of the entry, distill address at another host', DISTILL, { config: entry({ baseUrl: 'https://other.example/v1', apiKey: OAI }) }],
  ])('the distill address is not used: %s', async (_name, env, options) => {
    expectNotUsed(await openclaw(env, options));
  });

  it.each<[string, Env, OpenClaw]>([
    ['a distill key that is not OPENAI_API_KEY', { SHIELDCORTEX_DISTILL_API_KEY: OAI, OPENAI_API_KEY: PROJ }, {}],
    ['ANTHROPIC_API_KEY', { ANTHROPIC_API_KEY: ANT }, {}],
    ['a login file', {}, { files: FOLDER }],
    ['own key of an entry', {}, { config: entry({ apiKey: OAI }) }],
  ])('OPENAI_BASE_URL is no distill address: %s', async (_name, env, options) => {
    const all = { ...env, OPENAI_BASE_URL: GATEWAY };
    const o = await openclaw(all, options);
    expect(o.sent.filter((r) => r.url.startsWith(GATEWAY))).toEqual([]);
  });
});

describe('the OpenClaw config file', () => {
  const PLAIN_JSON = JSON.stringify(primary('openai/gpt-6'));
  const COMMENT = `{\n  // the usual model\n  "agents": { "defaults": { "model": { "primary": "openai/gpt-6" } } }\n}\n`;
  const KEY = { OPENAI_API_KEY: OAI };

  it.each<[string, Env, OpenClaw]>([
    ['a comment', KEY, { file: COMMENT }],
    ['$include below models', KEY, { file: JSON.stringify({ models: { providers: { openai: { $include: './openai.json' } } } }) }],
    ['$include in a list', KEY, { file: JSON.stringify({ models: { list: [{ $include: './a.json' }] } }) }],
    ['a list', KEY, { file: '[]' }],
    ['OPENCLAW_CONFIG_PATH names another file', { ...KEY, OPENCLAW_CONFIG_PATH: '/nowhere/openclaw.json' }, { file: PLAIN_JSON }],
    ['OPENCLAW_STATE_DIR names another folder', { ...KEY, OPENCLAW_STATE_DIR: '/nowhere' }, { file: null }],
    ['OPENCLAW_PROFILE=work', { ...KEY, OPENCLAW_PROFILE: 'work' }, { file: PLAIN_JSON }],
    ['a comment, with a login file', {}, { file: COMMENT, files: { 'openai.json': { apiKey: OAI } } }],
    ['a comment, with a login file and a distill address', { SHIELDCORTEX_DISTILL_BASE_URL: 'https://api.openai.com/v1' }, { file: COMMENT, files: { 'openai.json': { apiKey: OAI } } }],
  ])('not read in full means no request to any host: %s', async (_name, env, options) => {
    expectNotUsed(await openclaw({ CLAUDE_CONFIG_DIR: claudeLogin(), ...env }, options));
  });

  it.each<[string, Env, OpenClaw, string]>([
    ['no file', KEY, { file: null }, OAI_URL],
    ['strict JSON without an address', KEY, { file: PLAIN_JSON }, OAI_URL],
    ['OPENCLAW_STATE_DIR names the normal place', { ...KEY, OPENCLAW_STATE_DIR: HOME_DIR }, { file: PLAIN_JSON }, OAI_URL],
    ['OPENCLAW_CONFIG_PATH names the normal place, with a profile', { ...KEY, OPENCLAW_CONFIG_PATH: `${HOME_DIR}/openclaw.json`, OPENCLAW_PROFILE: 'work' }, { file: PLAIN_JSON }, OAI_URL],
    ['OPENCLAW_PROFILE=default', { ...KEY, OPENCLAW_PROFILE: 'default' }, { file: PLAIN_JSON }, OAI_URL],
    ['a comment, with a distill address', { ...KEY, SHIELDCORTEX_DISTILL_BASE_URL: GATEWAY }, { file: COMMENT }, `${GATEWAY}/chat/completions`],
  ])('sends: %s', async (_name, env, options, url) => {
    expectSent(await openclaw(env, options), url, OAI, /^gpt-/);
  });
});

describe('the check right before the request', () => {
  const send = (provider: { apiKey: string; baseUrl: string; model: string; source?: string }) => callDistillProvider({ configured: true, ...provider }, TEXT);

  it.each<[string, { apiKey: string; baseUrl: string; model: string; source?: string }]>([
    ['the address does not parse', { apiKey: OAI, baseUrl: 'nowhere', model: 'gpt-6' }],
    ['a known host without https', { apiKey: OAI, baseUrl: 'http://api.openai.com/v1', model: 'gpt-6' }],
    ['the key prefix and the host differ', { apiKey: ANT, baseUrl: 'https://api.openai.com/v1', model: 'gpt-6' }],
    ['the format and the host differ', { apiKey: PLAIN, baseUrl: 'https://api.openai.com/v1', model: 'gpt-6', source: 'anthropic' }],
    ['the model and the host differ', { apiKey: OAI, baseUrl: 'https://api.openai.com/v1', model: 'claude-opus-5-6' }],
    ['the key is no header value', { apiKey: 'sk-fake\nsecond', baseUrl: 'https://api.openai.com/v1', model: 'gpt-6' }],
  ])('sends nothing when %s, and the reason is a fixed word', async (_name, provider) => {
    const reason = await send(provider).then(() => 'sent', (e: Error) => e.message);
    expect(sent).toEqual([]);
    expect(reason).toMatch(/^(address-not-usable|key-not-usable|(key|format|model)-address-mismatch)$/);
  });

  it.each<[string, string, Json]>([
    ['a key that is not text', 'key-not-usable', { apiKey: 7 }],
    ['a blank key', 'key-not-usable', { apiKey: '  ' }],
    ['a key with a space before it', 'key-not-usable', { apiKey: ` ${PROJ}`, baseUrl: 'https://api.anthropic.com', model: 'claude-opus-5-6' }],
    ['a key with a space after it', 'key-not-usable', { apiKey: `${OAI} ` }],
    ['no model', 'model-not-usable', { model: undefined }],
    ['a model that is not text', 'model-not-usable', { model: 7 }],
    ['a blank model', 'model-not-usable', { model: ' ' }],
    ['a model with a control character', 'model-not-usable', { model: 'gpt-6\nsecond' }],
  ])('sends nothing for %s: %s', async (_name, word, part) => {
    await expect(send({ apiKey: OAI, baseUrl: GATEWAY, model: 'gpt-6', ...part })).rejects.toThrow(new Error(word));
    expect(sent).toEqual([]);
  });

  it.each([
    ['openai', { apiKey: OAI, baseUrl: 'https://api.openai.com/v1', model: 'gpt-6' }],
    ['anthropic', { apiKey: ANT, baseUrl: 'https://api.anthropic.com', model: 'claude-opus-5-6', source: 'anthropic' }],
  ])('a redirect is an error: %s', async (_name, provider) => {
    await send(provider);
    expect(sent.map((s) => s.redirect)).toEqual(['error']);
  });
});

describe('when nothing is sent', () => {
  const NOT_FITTING = { OPENAI_API_KEY: OR, SHIELDCORTEX_DISTILL_MODEL: 'team-model-7' };

  it.each<[string, () => Promise<Outcome>]>([
    ['hook', () => hook(NOT_FITTING)],
    ['OpenClaw', () => openclaw(NOT_FITTING)],
  ])('the default mode uses regex and says what to set: %s', async (_name, run) => {
    const o = await run();
    expectNothing(o);
    expect(o.reason).toBeUndefined();
    expect(o.lines).toHaveLength(1);
    expect(o.lines[0]).toContain('SHIELDCORTEX_DISTILL_API_KEY');
    expect(o.lines[0]).toContain('SHIELDCORTEX_DISTILL_BASE_URL');
  });

  it.each<[string, () => unknown]>([
    ['fetch rejects', async () => { throw new Error('marker-7'); }],
    ['fetch throws', () => { throw new Error('marker-7'); }],
    ['the body cannot be read', async () => ({ ok: true, status: 200, json: async () => { throw new TypeError('marker-7'); } })],
  ])('an error of the request becomes a fixed word, and there are no notes: %s', async (_name, stub) => {
    globalThis.fetch = stub as unknown as typeof fetch;
    for (const run of [hook, openclaw]) {
      const o = await run({ OPENAI_API_KEY: OAI });
      expect(o).toMatchObject({ path: 'skip', reason: 'request-failed', notes: 0 });
      expect(o.lines).toEqual(['[capture-distill] skip: request-failed']);
    }
  });

  it.each(['distill', 'distill_required'])('mode %s skips', async (mode) => {
    const o = await hook(NOT_FITTING, {}, mode);
    expect(o).toMatchObject({ sent: [], path: 'skip', reason: 'no-provider' });
  });

  it('mode regex says nothing about keys', async () => {
    expect(await hook(NOT_FITTING, {}, 'regex')).toMatchObject({ sent: [], path: 'regex', lines: [] });
  });

  it('no key at all says nothing about keys', async () => {
    expect(await hook({})).toMatchObject({ sent: [], path: 'regex', lines: [] });
  });

  it('no line has a key, an address or a model', async () => {
    const setups: Env[] = [
      NOT_FITTING,
      { OPENAI_API_KEY: OAI, OPENAI_BASE_URL: GATEWAY, SHIELDCORTEX_DISTILL_MODEL: 'team-model-7' },
      { ANTHROPIC_API_KEY: ANT, ANTHROPIC_BASE_URL: GATEWAY, SHIELDCORTEX_DISTILL_MODEL: 'team-model-7' },
      { OPENAI_API_KEY: OAI },
      { ANTHROPIC_API_KEY: ANT },
      { SHIELDCORTEX_DISTILL_API_KEY: 'sk-fake-o\nsecond', SHIELDCORTEX_DISTILL_MODEL: 'team-model-7' },
    ];
    const lines: string[] = [];
    for (const env of setups) {
      for (const run of [hook(env), openclaw(env), hook(env, {}, 'distill')]) lines.push(...(await run).lines);
    }
    const named = primary('gateway.example/m', { 'gateway.example': { apiKey: PLAIN, baseUrl: GATEWAY } });
    lines.push(...(await openclaw({ SHIELDCORTEX_DISTILL_BASE_URL: GATEWAY }, { config: named })).lines);
    expect(lines.length).toBeGreaterThanOrEqual(setups.length * 3);
    expect(lines.join('\n')).not.toMatch(/fake|second|example|https?:|team-model|gpt-|claude-|openrouter\.ai|api\.openai/i);
  });
});
