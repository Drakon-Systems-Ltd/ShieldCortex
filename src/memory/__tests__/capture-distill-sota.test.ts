import { describe, expect, it } from '@jest/globals';
import {
  L1_SALIENCE_CAP,
  allowRegexFallback,
  failClosedDistill,
  resolveCaptureMode,
  resolveDistillProvider,
  resolveHermesOAuthProvider,
  resolveProviderPreference,
  resolveClaudeCodeOAuthProvider,
  parseDistillResponseText,
  // category path covered below
  extractCaptureMemories,
  buildDistillPrompt,
} from '../../../scripts/lib/capture-distill.mjs';

describe('capture-distill fail-closed', () => {
  it('caps L1 salience at 0.7', () => {
    const r = failClosedDistill(null, [{ title: 't', content: 'c', salience: 0.99 }]);
    expect(r.ok).toBe(true);
    expect(r.memories[0].salience).toBe(L1_SALIENCE_CAP);
    expect(r.memories[0].capture_layer).toBe('L1');
  });

  it('skips on error — empty memories', () => {
    const r = failClosedDistill(new Error('timeout'), [{ title: 't', content: 'c' }]);
    expect(r.ok).toBe(false);
    expect(r.memories).toEqual([]);
  });

  it('rejects invalid schema', () => {
    const r = failClosedDistill(null, null);
    expect(r.ok).toBe(false);
    expect(r.reason).toBe('invalid-schema');
  });

  it('regex fallback only in explicit regex mode', () => {
    expect(allowRegexFallback('distill')).toBe(false);
    expect(allowRegexFallback('distill_required')).toBe(false);
    expect(allowRegexFallback('regex')).toBe(true);
  });

  it('defaults to distill when provider configured', () => {
    expect(resolveCaptureMode(undefined, { providerConfigured: true })).toBe('distill');
    expect(resolveCaptureMode(undefined, { providerConfigured: false })).toBe('regex');
  });

  it('normalizes unknown categories to note', () => {
    const r = failClosedDistill(null, [{ title: 't', content: 'c', category: 'WAT' }]);
    expect(r.memories[0].category).toBe('note');
  });
});

describe('capture-distill provider + parse', () => {
  it('resolveDistillProvider detects openai key from env', () => {
    const p = resolveDistillProvider({ OPENAI_API_KEY: 'sk-test' }, {});
    expect(p.configured).toBe(true);
    expect(p.source).toBe('openai-compatible');
    expect(p.apiKey).toBe('sk-test');
  });

  it('resolveDistillProvider detects anthropic key', () => {
    const p = resolveDistillProvider({ ANTHROPIC_API_KEY: 'sk-ant-test' }, {});
    expect(p.configured).toBe(true);
    expect(p.source).toBe('anthropic');
  });

  it('resolveDistillProvider unconfigured without keys or oauth', () => {
    const p = resolveDistillProvider(
      { SHIELDCORTEX_DISTILL_OAUTH: '0', HOME: '/tmp/no-hermes-home-sc-test' },
      {},
    );
    expect(p.configured).toBe(false);
  });

  it('resolveHermesOAuthProvider can be disabled', () => {
    const p = resolveHermesOAuthProvider({ SHIELDCORTEX_DISTILL_OAUTH: '0' }, {});
    expect(p.configured).toBe(false);
  });

  it('resolveProviderPreference puts explicit list first', () => {
    const list = resolveProviderPreference(
      { SHIELDCORTEX_DISTILL_OAUTH_PROVIDER: 'anthropic,claude-oauth' },
      {},
      '/tmp/no-hermes-home-sc-test',
    );
    expect(list[0]).toBe('anthropic');
    expect(list).toContain('claude-oauth');
  });

  it('resolveProviderPreference default chain covers major providers', () => {
    const list = resolveProviderPreference({}, {}, '/tmp/no-hermes-home-sc-test');
    for (const id of ['xai-oauth', 'openai-codex', 'anthropic', 'claude-oauth', 'gemini']) {
      expect(list).toContain(id);
    }
  });

  it('resolveClaudeCodeOAuthProvider missing file is unconfigured', () => {
    const p = resolveClaudeCodeOAuthProvider({ HOME: '/tmp/no-claude-home-sc-test', CLAUDE_CONFIG_DIR: '/tmp/no-claude-home-sc-test' });
    expect(p.configured).toBe(false);
  });

  it('parseDistillResponseText accepts fenced json', () => {
    const text = '```json\n{"memories":[{"title":"A","content":"B","salience":0.9}]}\n```';
    const arr = parseDistillResponseText(text);
    expect(arr).toHaveLength(1);
    const closed = failClosedDistill(null, arr);
    expect(closed.memories[0].salience).toBe(L1_SALIENCE_CAP);
  });

  it('buildDistillPrompt clips long transcripts', () => {
    const long = 'x'.repeat(50_000);
    const { user } = buildDistillPrompt(long);
    expect(user.length).toBeLessThan(30_000);
  });
});

describe('extractCaptureMemories', () => {
  const transcript = 'A'.repeat(200) + '\nWe decided to use inject pack v2 with nativeContract sc_only on TARS.';

  it('uses regex path when mode=regex', async () => {
    const r = await extractCaptureMemories(transcript, {
      mode: 'regex',
      env: {},
      config: {},
      regexExtract: () => [{ title: 'regex-hit', content: 'from regex', category: 'note', salience: 0.5, tags: [] }],
      log: () => {},
    });
    expect(r.path).toBe('regex');
    expect(r.memories[0].title).toBe('regex-hit');
  });

  it('skips without regex fallback when distill fails', async () => {
    const fetchImpl = async () => {
      throw new Error('network-down');
    };
    const r = await extractCaptureMemories(transcript, {
      mode: 'distill',
      env: { OPENAI_API_KEY: 'sk-test', SHIELDCORTEX_DISTILL_OAUTH: '0' },
      config: {},
      fetchImpl,
      regexExtract: () => [{ title: 'should-not', content: 'nope', category: 'note', salience: 0.5 }],
      log: () => {},
    });
    expect(r.path).toBe('skip');
    expect(r.memories).toEqual([]);
  });

  it('names an answer that is not valid JSON without quoting it', async () => {
    const lines: string[] = [];
    const r = await extractCaptureMemories(transcript, {
      mode: 'distill',
      env: { OPENAI_API_KEY: 'sk-test', SHIELDCORTEX_DISTILL_OAUTH: '0' },
      config: {},
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        json: async () => ({ choices: [{ message: { content: '{"memories":[zanzibar7731 {"title":"T"}]} and more' } }] }),
      }),
      regexExtract: () => [],
      log: (line: string) => { lines.push(line); },
    });
    expect(lines).toEqual(['[capture-distill] skip: invalid-json']);
    expect(r).toEqual({ memories: [], path: 'skip', reason: 'invalid-json' });
  });

  it.each<[string, Record<string, string>]>([
    ['openai', { OPENAI_API_KEY: 'sk-test' }],
    ['anthropic', { ANTHROPIC_API_KEY: 'sk-ant-test' }],
  ])('names a response body that is not valid JSON without quoting it: %s', async (_label, key) => {
    const lines: string[] = [];
    const run = (json: () => Promise<unknown>) => extractCaptureMemories(transcript, {
      mode: 'distill',
      env: { ...key, SHIELDCORTEX_DISTILL_OAUTH: '0' },
      config: {},
      fetchImpl: async () => ({ ok: true, status: 200, json }),
      regexExtract: () => [],
      log: (line: string) => { lines.push(line); },
    });
    await run(async () => JSON.parse('zanzibar7731 is no JSON'));
    // Another failure while the body is read keeps its own name.
    await run(async () => { throw Object.assign(new Error('aborted'), { name: 'AbortError' }); });
    expect(lines).toEqual(['[capture-distill] skip: invalid-json', '[capture-distill] skip: timeout']);
  });

  it('distills via mock openai response', async () => {
    const fetchImpl = async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        choices: [{
          message: {
            content: JSON.stringify({
              memories: [
                { title: 'Inject contract', content: 'Use sc_only on TARS', category: 'decision', salience: 0.9 },
              ],
            }),
          },
        }],
      }),
    });
    const r = await extractCaptureMemories(transcript, {
      mode: 'distill',
      env: { OPENAI_API_KEY: 'sk-test', SHIELDCORTEX_DISTILL_OAUTH: '0' },
      config: {},
      fetchImpl,
      regexExtract: () => [],
      log: () => {},
    });
    expect(r.path).toBe('distill');
    expect(r.memories).toHaveLength(1);
    expect(r.memories[0].title).toBe('Inject contract');
    expect(r.memories[0].salience).toBe(L1_SALIENCE_CAP);
    expect(r.memories[0].capture_layer).toBe('L1');
  });

  it('distill_required without provider skips', async () => {
    const r = await extractCaptureMemories(transcript, {
      mode: 'distill_required',
      env: { SHIELDCORTEX_DISTILL_OAUTH: '0', HOME: '/tmp/no-hermes-home-sc-test' },
      config: {},
      regexExtract: () => [{ title: 'nope', content: 'x', category: 'note', salience: 0.4 }],
      log: () => {},
    });
    expect(r.path).toBe('skip');
    expect(r.memories).toEqual([]);
  });

  it('maps distill decision/bug categories onto schema-valid labels', () => {
    const raw = [
      { title: 'Dec', content: 'We decided X', category: 'decision', salience: 0.5 },
      { title: 'Bug', content: 'Fixed Y', category: 'bug', salience: 0.5 },
    ];
    const res = failClosedDistill(null, raw);
    expect(res.ok).toBe(true);
    expect(res.memories).toHaveLength(2);
    expect(res.memories[0].category).toBe('architecture');
    expect(res.memories[1].category).toBe('error');
  });

});
