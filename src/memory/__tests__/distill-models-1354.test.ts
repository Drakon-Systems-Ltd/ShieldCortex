import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import {
  callDistillProvider,
  checkDistillRequest,
  extractCaptureMemories,
  resolveDistillProvider,
  resolveHermesOAuthProvider,
} from '../../../scripts/lib/capture-distill.mjs';
import { resolveOpenClawDistillProvider } from '../../../scripts/lib/openclaw-distill-auth.mjs';
import { extractSessionMemoriesWithDistill } from '../../../scripts/lib/openclaw-extract.mjs';
import {
  DISTILL_DEFAULTS,
  RETIRED_DISTILL_MODELS,
  defaultDistillModel,
  distillRequestExtras,
} from '../../../scripts/lib/distill-models.mjs';

const LIB = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../scripts/lib');

/** Written out here on purpose: a test that read them from the table could not see it change. */
const EXPECTED_MODEL: Record<string, string> = {
  anthropic: 'claude-haiku-5-5',
  openai: 'gpt-6-luna',
  codex: 'gpt-6-luna',
  google: 'gemini-3.5-flash-lite',
  deepseek: 'deepseek-flash',
  openrouter: 'openai/gpt-6-luna',
  nous: 'openai/gpt-6-luna',
  minimax: 'MiniMax-M3.1-Flash',
  qwen: 'qwen3.6-flash',
  xai: 'grok-4.3',
};

const JSON_MODE = { response_format: { type: 'json_object' } };

/** The request fields besides model, prompt and (Anthropic) max_tokens. */
const EXPECTED_FIELDS: Record<string, Record<string, unknown>> = {
  anthropic: { thinking: { type: 'disabled' } },
  openai: { ...JSON_MODE, reasoning_effort: 'none' },
  codex: { ...JSON_MODE, reasoning_effort: 'none' },
  google: JSON_MODE,
  deepseek: { ...JSON_MODE, thinking: { type: 'disabled' } },
  openrouter: { ...JSON_MODE, reasoning_effort: 'none' },
  nous: { ...JSON_MODE, reasoning_effort: 'none' },
  minimax: { reasoning_effort: 'low' },
  qwen: { ...JSON_MODE, enable_thinking: false },
  xai: JSON_MODE,
};

const ANSWER = JSON.stringify({ memories: [{ title: 'T', content: 'C' }] });
const TEXT = 'We decided to keep the build cache for a week. '.repeat(5);

let dir: string;
beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1354-')); });
afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

const CUSTOM = 'https://distill.invalid/v1';

/** Sends one distill request to a stub and returns its body and the parsed answer. */
async function send(source: 'anthropic' | 'openai-compatible', model: string, content?: unknown, baseUrl = CUSTOM) {
  const bodies: Array<Record<string, unknown>> = [];
  const memories = await callDistillProvider(
    { configured: true, apiKey: 'fake-key', baseUrl, model, source },
    TEXT,
    {
      fetchImpl: async (_url, init) => {
        bodies.push(JSON.parse(String(init?.body)));
        const reply = source === 'anthropic'
          ? { content: content ?? [{ type: 'text', text: ANSWER }] }
          : { choices: [{ message: { content: ANSWER } }] };
        return { ok: true, status: 200, json: async () => reply };
      },
    },
  );
  expect(bodies).toHaveLength(1);
  const { messages, system, ...fields } = bodies[0];
  expect(Array.isArray(messages)).toBe(true);
  expect(typeof system).toBe(source === 'anthropic' ? 'string' : 'undefined');
  return { fields, memories };
}

/** What capture-distill picks for a login found on disk. No Python helper, no real home folder. */
function hermesModel(providerId: string, extraEnv: Record<string, string> = {}, config = {}) {
  fs.writeFileSync(path.join(dir, 'auth.json'), JSON.stringify({
    credential_pool: { [providerId]: [{ api_key: 'fake-key', base_url: 'https://distill.invalid/v1' }] },
  }));
  fs.writeFileSync(path.join(dir, '.credentials.json'), JSON.stringify({ accessToken: 'fake-token' }));
  const found = resolveHermesOAuthProvider({
    HERMES_HOME: dir,
    CLAUDE_CONFIG_DIR: dir,
    PYTHON: path.join(dir, 'no-python'),
    SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: providerId,
    ...extraEnv,
  }, config);
  expect(found.configured).toBe(true);
  // The answer must come from the login this row names.
  if (providerId !== 'claude-oauth') expect(found.auth).toMatch(/^hermes-authjson:/);
  return found.model;
}

function openClawModel(provider: string) {
  fs.mkdirSync(path.join(dir, 'credentials'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'credentials', 'auth-profiles.json'), JSON.stringify({
    provider, apiKey: 'fake-key', baseUrl: 'https://distill.invalid/v1',
  }));
  const found = resolveOpenClawDistillProvider({
    env: { SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: provider },
    openclawHome: dir,
    config: {},
    shieldConfig: {},
  });
  expect(found.configured).toBe(true);
  return found.model;
}

describe('the default distill models (#1354)', () => {
  it('are the expected ones, for exactly these families', () => {
    const models = Object.fromEntries(Object.entries(DISTILL_DEFAULTS).map(([k, v]) => [k, v.model]));
    expect(models).toEqual(EXPECTED_MODEL);
  });

  it('are not on the retired list', () => {
    for (const { model } of Object.values(DISTILL_DEFAULTS)) {
      expect(RETIRED_DISTILL_MODELS).not.toContain(model);
    }
  });

  it('the retired list has every former default that is gone, going or retired for its login', () => {
    expect([...RETIRED_DISTILL_MODELS].sort()).toEqual([
      'gpt-4.1-mini', 'gpt-5.5', 'gemini-2.0-flash', 'deepseek-chat', 'openai/gpt-4.1-mini',
      'hermes-3-llama-3.1-8b', 'MiniMax-M2', 'qwen3-coder-flash',
    ].sort());
  });

  it('the extras of a model are for its own provider; elsewhere no field is added', () => {
    for (const { owner, model, extras } of Object.values(DISTILL_DEFAULTS)) {
      expect(distillRequestExtras(model, owner)).toEqual(extras);
      expect(distillRequestExtras(model, '')).toEqual({ body: {}, jsonMode: extras.jsonMode });
    }
  });

  it('a name that is no family has no default, also a name every object has', () => {
    expect(defaultDistillModel('no-such-provider')).toBeUndefined();
    expect(defaultDistillModel('constructor')).toBeUndefined();
  });

  it.each(['capture-distill.mjs', 'openclaw-distill-auth.mjs'])('no model id is written in %s', (file) => {
    const source = fs.readFileSync(path.join(LIB, file), 'utf-8');
    const ids = source.match(
      /claude-(?:haiku|sonnet|opus|fable)|gpt-\d|gemini-\d|grok-\d|qwen\d|minimax-m\d|hermes-\d|deepseek-(?:chat|flash)/gi,
    );
    expect(ids).toBeNull();
  });
});

describe('both resolvers pick the same model for the same family (#1354)', () => {
  it.each([
    // family, name in Hermes, name in OpenClaw
    ['anthropic', 'anthropic', 'anthropic'],
    ['anthropic', 'claude-oauth', 'claude-cli'],
    ['openai', 'openai-api', 'openai'],
    // Codex and OpenAI have the same default today, so this row cannot tell which of the two matched.
    ['codex', 'openai-codex', 'openai-codex'],
    ['google', 'gemini', 'gemini'],
    ['google', 'google', 'google'],
    ['deepseek', 'deepseek', 'deepseek'],
    ['openrouter', 'openrouter', 'openrouter'],
    ['nous', 'nous', 'nous'],
    ['minimax', 'minimax-oauth', 'minimax'],
    ['qwen', 'qwen-oauth', 'qwen'],
    ['xai', 'xai-oauth', 'xai'],
    ['xai', 'grok', 'grok'],
  ])('%s: %s in Hermes, %s in OpenClaw', (family, hermesName, openClawName) => {
    expect([hermesModel(hermesName), openClawModel(openClawName)])
      .toEqual([EXPECTED_MODEL[family], EXPECTED_MODEL[family]]);
  });

  it('a login saved as chatgpt is skipped without a model, and used with one', () => {
    fs.mkdirSync(path.join(dir, 'credentials'));
    fs.writeFileSync(path.join(dir, 'credentials', 'auth-profiles.json'), JSON.stringify({ provider: 'chatgpt', apiKey: 'fake-key' }));
    const find = (env: Record<string, string>) => resolveOpenClawDistillProvider({
      env: { SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'chatgpt', ...env }, openclawHome: dir, config: {}, shieldConfig: {},
    });
    expect(find({})).toEqual({ configured: false, reason: 'no-fit' });
    expect(find({ SHIELDCORTEX_DISTILL_MODEL: 'gpt-6-luna' }))
      .toMatchObject({ configured: true, baseUrl: 'https://chatgpt.com/backend-api/codex', model: 'gpt-6-luna' });
  });

  it('an unknown provider gets the fallback of each file', () => {
    expect(hermesModel('no-such-provider')).toBe(EXPECTED_MODEL.xai);
    expect(openClawModel('no-such-provider')).toBe(EXPECTED_MODEL.openai);
  });

  it('a key from the environment gets the default of its family', () => {
    expect(resolveDistillProvider({ OPENAI_API_KEY: 'fake-key' }, {}).model).toBe(EXPECTED_MODEL.openai);
    expect(resolveDistillProvider({ ANTHROPIC_API_KEY: 'sk-ant-fake' }, {}).model).toBe(EXPECTED_MODEL.anthropic);
  });

  it('a model the user set still wins, the environment before the config', () => {
    const env = { SHIELDCORTEX_DISTILL_MODEL: 'my-env-model' };
    const config = { memory: { distill: { model: 'my-config-model' } } };
    expect(resolveDistillProvider({ OPENAI_API_KEY: 'fake-key', ...env }, config).model).toBe('my-env-model');
    expect(resolveDistillProvider({ OPENAI_API_KEY: 'fake-key' }, config).model).toBe('my-config-model');
    expect(hermesModel('deepseek', env, config)).toBe('my-env-model');
    expect(hermesModel('deepseek', {}, config)).toBe('my-config-model');
  });
});

describe('the distill request fits the model (#1354)', () => {
  it.each(Object.keys(EXPECTED_MODEL))('%s: the exact fields at its own address, and no temperature', async (family) => {
    const address = PROVIDERS.find(([name]) => name === family)?.[3];
    const { fields } = await send(family === 'anthropic' ? 'anthropic' : 'openai-compatible', EXPECTED_MODEL[family], undefined, address);
    expect(fields).toEqual(expectedFields(family));
  });

  it.each(Object.values(EXPECTED_MODEL))('%s at a custom address: no added field, in either format', async (model) => {
    const jsonMode = model === EXPECTED_MODEL.minimax ? {} : JSON_MODE;
    expect((await send('openai-compatible', model)).fields).toEqual({ model, ...jsonMode });
    expect((await send('anthropic', model)).fields).toEqual({ model, max_tokens: 4000 });
  });

  it.each([
    'my-own-model',
    // Close to a table id is not the table id.
    'gpt-6-luna-2026-12-01', 'GPT-6-LUNA', 'other/gpt-6-luna', 'claude-haiku-5-5-20261201', 'minimax-m3.1-flash',
  ])('%s, a model outside the table: the plain request', async (model) => {
    expect((await send('openai-compatible', model)).fields).toEqual({ model, ...JSON_MODE });
    expect((await send('anthropic', model)).fields).toEqual({ model, max_tokens: 4000 });
  });
});

type Env = Record<string, string>;
interface Sent { url: string; fields: Record<string, unknown> }

/** One capture through the whole route, with a stand-in for the global fetch. */
async function capture(route: 'hook' | 'openclaw', env: Env, config: Record<string, unknown> = {}): Promise<Sent> {
  const all: Sent[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (url: unknown, init: { body: string }) => {
    const fields = JSON.parse(init.body) as Record<string, unknown>;
    delete fields.messages;
    delete fields.system;
    all.push({ url: String(url), fields });
    return {
      ok: true,
      status: 200,
      json: async () => ({ content: [{ type: 'text', text: ANSWER }], choices: [{ message: { content: ANSWER } }] }),
    };
  }) as unknown as typeof fetch;
  const vars = { HERMES_HOME: dir, CLAUDE_CONFIG_DIR: dir, PYTHON: path.join(dir, 'no-python'), ...env };
  try {
    const r = route === 'hook'
      ? await extractCaptureMemories(TEXT, { env: vars, config, log: () => {} })
      : await extractSessionMemoriesWithDistill(TEXT, {
        env: vars, openclawHome: dir, openclawConfig: {}, shieldConfig: config, log: () => {},
      });
    expect(r.path).toBe('distill');
  } finally {
    globalThis.fetch = realFetch;
  }
  expect(all).toHaveLength(1);
  return all[0];
}

/** The whole request apart from the prompt. */
function expectedFields(family: string, model = EXPECTED_MODEL[family]) {
  return { model, ...(family === 'anthropic' ? { max_tokens: 4000 } : {}), ...EXPECTED_FIELDS[family] };
}

/** Family, its name in Hermes and in OpenClaw, its own address, and where the request goes. */
const PROVIDERS: Array<[string, string, string, string, string]> = [
  ['anthropic', 'anthropic', 'anthropic', 'https://api.anthropic.com', 'https://api.anthropic.com/v1/messages'],
  ...([
    ['openai', 'openai-api', 'openai', 'https://api.openai.com/v1'],
    ['codex', 'openai-codex', 'openai-codex', 'https://chatgpt.com/backend-api/codex'],
    ['google', 'gemini', 'google', 'https://generativelanguage.googleapis.com/v1beta/openai'],
    ['deepseek', 'deepseek', 'deepseek', 'https://api.deepseek.com/v1'],
    ['openrouter', 'openrouter', 'openrouter', 'https://openrouter.ai/api/v1'],
    ['nous', 'nous', 'nous', 'https://inference-api.nousresearch.com/v1'],
    ['minimax', 'minimax-oauth', 'minimax', 'https://api.minimax.io/v1'],
    ['qwen', 'qwen-oauth', 'qwen', 'https://portal.qwen.ai/v1'],
    ['xai', 'xai-oauth', 'xai', 'https://api.x.ai/v1'],
  ].map(([family, hermes, openclaw, address]): [string, string, string, string, string] => (
    [family, hermes, openclaw, address, `${address}/chat/completions`]
  ))),
];

describe('each default model at its own provider (#1354)', () => {
  it('the list above has every family of the table', () => {
    expect(PROVIDERS.map(([family]) => family).sort()).toEqual(Object.keys(DISTILL_DEFAULTS).sort());
  });

  it.each(PROVIDERS)('%s: it passes the check and is what is sent, in both routes', async (family, hermes, openclaw, address, url) => {
    // Logins without an address: each goes to its provider's own one.
    fs.writeFileSync(path.join(dir, 'auth.json'), JSON.stringify({ credential_pool: { [hermes]: [{ api_key: 'fake-key' }] } }));
    fs.mkdirSync(path.join(dir, 'credentials'));
    fs.writeFileSync(path.join(dir, 'credentials', 'auth-profiles.json'), JSON.stringify({ provider: openclaw, apiKey: 'fake-key' }));
    const hermesEnv = { HERMES_HOME: dir, CLAUDE_CONFIG_DIR: dir, PYTHON: path.join(dir, 'no-python'), SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: hermes };
    const openclawEnv = { SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: openclaw };

    const found = [
      resolveHermesOAuthProvider(hermesEnv, {}),
      resolveOpenClawDistillProvider({ env: openclawEnv, openclawHome: dir, config: {}, shieldConfig: {} }),
    ];
    for (const provider of found) {
      expect(provider).toMatchObject({ configured: true, baseUrl: address, model: EXPECTED_MODEL[family] });
      expect(checkDistillRequest(provider)).toEqual({ ok: true, url, anthropic: family === 'anthropic', owner: family === 'codex' ? 'openai' : family });
    }
    const expected = { url, fields: expectedFields(family) };
    expect(await capture('hook', hermesEnv)).toEqual(expected);
    expect(await capture('openclaw', openclawEnv)).toEqual(expected);
  });
});

describe.each(['hook', 'openclaw'] as const)('the extras go by the model that is sent (#1354): %s', (route) => {
  // At chatgpt.com this pair gets the default of OpenAI, which owns that host.
  it.each(PROVIDERS.filter(([family]) => family !== 'codex'))(
    'OPENAI_API_KEY with OPENAI_BASE_URL at %s gets the default and the extras of that provider',
    async (family, _hermes, _openclaw, address, url) => {
      expect(await capture(route, { OPENAI_API_KEY: 'fake-key', OPENAI_BASE_URL: address }))
        .toEqual({ url, fields: expectedFields(family) });
    },
  );

  it('a model the user set is sent, from the environment or the config, as the plain request', async () => {
    const key = { ANTHROPIC_API_KEY: 'sk-ant-fake' };
    const config = { memory: { distill: { model: 'claude-my-config-model' } } };
    expect((await capture(route, { ...key, SHIELDCORTEX_DISTILL_MODEL: 'claude-my-env-model' }, config)).fields)
      .toEqual({ model: 'claude-my-env-model', max_tokens: 4000 });
    expect((await capture(route, key, config)).fields).toEqual({ model: 'claude-my-config-model', max_tokens: 4000 });
  });

  it('a table model the user set gets its extras at its own address only', async () => {
    const at = (OPENAI_BASE_URL: string) => ({ OPENAI_API_KEY: 'fake-key', OPENAI_BASE_URL, SHIELDCORTEX_DISTILL_MODEL: 'qwen3.6-flash' });
    expect((await capture(route, at('https://portal.qwen.ai/v1'))).fields).toEqual(expectedFields('qwen'));
    expect((await capture(route, at('https://openrouter.ai/api/v1'))).fields).toEqual({ model: 'qwen3.6-flash', ...JSON_MODE });
    expect((await capture(route, at(CUSTOM))).fields).toEqual({ model: 'qwen3.6-flash', ...JSON_MODE });
  });

  it('a default at a custom address is the plain request', async () => {
    expect((await capture(route, { OPENAI_API_KEY: 'fake-key', OPENAI_BASE_URL: CUSTOM })).fields)
      .toEqual({ model: EXPECTED_MODEL.openai, ...JSON_MODE });
  });
});

describe('the answer of a model that thinks (#1354)', () => {
  const answer = { type: 'text', text: ANSWER };

  it.each<[string, unknown[]]>([
    ['a thinking block first', [{ type: 'thinking', thinking: 'Is {this} one?', signature: 'x' }, answer]],
    ['a block of another type that has a text', [{ type: 'thinking', text: 'Is {this} one?' }, answer]],
    ['an answer over two text blocks', [
      { type: 'text', text: '{"memories":[' }, { type: 'text', text: '{"title":"T","content":"C"}]}' },
    ]],
    ['an answer block without a type', [{ text: ANSWER }]],
    ['an answer block whose type is null', [{ type: null, text: ANSWER }]],
    ['empty and odd blocks around the answer', [null, 'x', { type: 'text' }, answer]],
  ])('is read: %s', async (_label, content) => {
    await expect(send('anthropic', EXPECTED_MODEL.anthropic, content))
      .resolves.toMatchObject({ memories: [{ title: 'T', content: 'C' }] });
  });

  it.each<[string, unknown]>([
    ['content that is no list', ANSWER],
    ['an empty list', []],
    ['an empty text', [{ type: 'text', text: '' }]],
    ['only a thinking block', [{ type: 'thinking', thinking: ANSWER }]],
  ])('there is none: %s', async (_label, content) => {
    await expect(send('anthropic', EXPECTED_MODEL.anthropic, content)).rejects.toThrow('empty-response');
  });
});
