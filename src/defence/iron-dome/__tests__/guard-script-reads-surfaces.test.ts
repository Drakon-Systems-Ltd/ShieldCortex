/**
 * The further script reads (see guard-script-reads.test.ts) through the two
 * live surfaces: the Claude Code hook process and the OpenClaw interceptor,
 * each with its own file reader. Nothing in the scripts is ever executed.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { requireFreshBuiltArtefacts } from '../../../__tests__/built-artefact-freshness.js';
import { createInterceptor, DEFAULT_CONFIG, type BrokerRuntime } from '../../../../plugins/openclaw/interceptor.js';
import { brokerDecision, timeoutOutcome } from '../approval-broker.js';
import { normaliseBrokerConfig } from '../broker-config.js';
import { __furtherJudgingForTest as seam, evaluateToolCall } from '../tool-action-guard.js';
import { PHASE2_FIXTURES } from './fixtures/adr002/phase2.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
const MARK = 'sudo true\n';
const TEXT = 'echo distinctive-script-text\n';
const OPAQUE = 'opaque-script-invocation';
const ESC = 'privilege-escalation';

let root: string;
let home: string;
let work: string;
beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sc-reads-live-')));
  home = path.join(root, 'home');
  work = path.join(root, 'work');
  fs.mkdirSync(path.join(home, '.shieldcortex'), { recursive: true });
  fs.mkdirSync(work);
  for (let i = 1; i <= 257; i++) put(`e${i}.sh`, TEXT);
  put('mark.sh', MARK);
});
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

const put = (name: string, body: string): void => fs.writeFileSync(path.join(work, name), body);
const seq = (n: number): string[] => Array.from({ length: n }, (_, i) => `bash ./e${i + 1}.sh`);
const nested3 = `sh -c "sh -c 'sh -c \\"bash ./mark.sh\\"'"`;

/** Calls that must be held, on both surfaces. */
const HELD: Array<[string, () => string]> = [
  ['the marker in script 9', () => [...seq(8), 'bash ./mark.sh'].join('; ')],
  ['one file, two interpreters', () => 'node ./mark.sh; bash ./mark.sh'],
  ['nesting 3', () => nested3],
];
/** 257 scripts named by one parent, so the call itself stays short. */
const past256 = (): string => { put('all.sh', seq(257).join('\n')); return 'bash ./all.sh'; };

const PUSH = 'git push --force\n';
const GFP = 'git-force-push';
/** `first` as script 8 and `further` as script 9. */
const eightThen = (first: string, further: string): string => {
  put('first.sh', first);
  put('ninth.sh', further);
  return [...seq(7), 'bash ./first.sh', 'bash ./ninth.sh'].join('; ');
};
/** Two later groups, each with its own ask. */
const twoGroups = (one: string, two: string): string => {
  put('one.sh', one);
  put('two.sh', two);
  return [...seq(8), 'bash ./one.sh', ...seq(16).slice(8, 15), 'bash ./two.sh'].join('; ');
};
/** A self-protection line, taken from the committed corpus row. */
const guarded = (): string => {
  const command = PHASE2_FIXTURES.find(f => f.id === '874/guard-config-write-control')?.args?.command;
  if (typeof command !== 'string') throw new Error('the committed corpus row moved');
  return `${command}\n`;
};
const FLOOR = 'touch-guard-config';
const BOTH: Array<[boolean]> = [[true], [false]];

describe('the Claude Code hook', () => {
  beforeAll(() => requireFreshBuiltArtefacts({
    repoRoot: REPO,
    sources: [path.join(REPO, 'src/defence/iron-dome/tool-action-guard.ts')],
    artefacts: [path.join(REPO, 'dist/defence/iron-dome/tool-action-guard.js')],
  }));

  // The built guard on a clock that stands still, so that a slow machine does
  // not change an answer. The time limit has its own suites.
  let dist: string;
  beforeAll(() => {
    dist = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sc-reads-dist-')));
    const from = path.join(REPO, 'dist', 'defence', 'iron-dome');
    const to = path.join(dist, 'defence', 'iron-dome');
    fs.mkdirSync(to, { recursive: true });
    for (const f of fs.readdirSync(from).filter(x => x.endsWith('.js'))) {
      const url = JSON.stringify(pathToFileURL(path.join(from, f)).href);
      const still = f === 'tool-action-guard.js' ? `import { __furtherJudgingForTest as seam } from ${url};\nseam.now = () => 0;\n` : '';
      fs.writeFileSync(path.join(to, f), `export * from ${url};\n${still}`);
    }
  });
  afterAll(() => { fs.rmSync(dist, { recursive: true, force: true }); });

  function hook(command: string, autoApprove: string[] = [], permissionMode = 'default', enforce = true) {
    const state = path.join(home, '.shieldcortex');
    // Each call starts with no rows, so a row read back is this call's own.
    fs.rmSync(path.join(state, 'audit'), { recursive: true, force: true });
    fs.writeFileSync(path.join(state, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce, autoApprove } }));
    const res = spawnSync(process.execPath, [path.join(REPO, 'scripts/pre-tool-hook.mjs')], {
      input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, session_id: 'd'.repeat(32), cwd: work, permission_mode: permissionMode }),
      encoding: 'utf8', timeout: 15_000,
      env: { PATH: '/usr/bin:/bin', HOME: home, USERPROFILE: home, SHIELDCORTEX_CONFIG_DIR: state, SHIELDCORTEX_DIST_ROOT: dist },
    });
    expect(res.status).toBe(0);
    const rows = (fs.readdirSync(state, { recursive: true }) as string[])
      .filter(f => f.endsWith('.jsonl'))
      .flatMap(f => fs.readFileSync(path.join(state, f), 'utf8').split('\n').filter(Boolean))
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(r => r.firewallResult === 'ACTION_GUARD');
    const decision = res.stdout.trim()
      ? (JSON.parse(res.stdout) as { hookSpecificOutput?: { permissionDecision?: string } }).hookSpecificOutput?.permissionDecision
      : undefined;
    // The main audit file only, without the notifier's own rows; `rows` also
    // holds the per-session copy.
    const main = (fs.readdirSync(path.join(state, 'audit')) as string[]).filter(f => f.startsWith('realtime-'))
      .flatMap(f => fs.readFileSync(path.join(state, 'audit', f), 'utf8').trim().split('\n'))
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(r => r.firewallResult === 'ACTION_GUARD' && r.action !== 'notify');
    return { decision, rows, main };
  }
  const last = (r: { main: Array<Record<string, unknown>> }): Record<string, unknown> => r.main.at(-1)!;

  it.each(HELD)('asks on %s and writes the row', (_name, command) => {
    const { decision, rows } = hook(command());
    expect(decision).toBe('ask');
    expect(rows.some(r => (r.threats as string[]).includes(ESC))).toBe(true);
  });

  it('records a 257-script call without script text or a full path', () => {
    const { decision, rows } = hook(past256());
    expect(decision).toBeUndefined();
    expect(rows).toHaveLength(1);
    expect(rows[0]!.threats).toEqual([OPAQUE]);
    expect(JSON.stringify(rows[0])).not.toMatch(/distinctive-script-text/);
    expect(JSON.stringify(rows[0])).not.toContain(work);
  });

  // The first eight scripts hold the call; a further one carries another signal.
  it.each([
    ['git-force-push', 'git push --force\n'],
    [OPAQUE, 'a\0b'],
  ])('an entry for %s, found only in a further script, does not release the call', (entry, body) => {
    put('ninth.sh', body);
    const command = ['bash ./mark.sh', ...seq(7), 'bash ./ninth.sh'].join('; ');
    expect(hook(command, [entry]).decision).toBe('ask');
    // With no prompt to raise it is a denial, whose record keeps the evidence rows.
    expect(hook(command, [entry], 'bypassPermissions').decision).toBe('deny');
    const denials = fs.readFileSync(path.join(home, '.shieldcortex', 'denials.jsonl'), 'utf8').trim().split('\n')
      .map(l => JSON.parse(l) as { signals: string[]; matches: Array<{ signal: string }> });
    expect(denials.at(-1)!.signals).toEqual([ESC]);
    expect(denials.at(-1)!.matches.map(m => m.signal)).toEqual([ESC, entry]);
  });
  it('an entry for the signal of the first scripts still releases it', () => {
    put('ninth.sh', 'git push --force\n');
    expect(hook(['bash ./mark.sh', ...seq(7), 'bash ./ninth.sh'].join('; '), [ESC]).decision).toBeUndefined();
  });

  // ── what the row and the release settings see of the further scripts ──
  it('a further tied signal is on the row by name, and not among its threats', () => {
    const row = last(hook(eightThen(MARK, PUSH)));
    expect(row).toMatchObject({ threats: [ESC], extraSignals: [GFP] });
    expect(JSON.stringify(row)).not.toContain(work);
  });
  it('two groups: an entry for either signal releases the call, as with both in the first eight', () => {
    const late = twoGroups(MARK, PUSH);
    const early = 'bash ./one.sh; bash ./two.sh';
    for (const entry of [ESC, GFP]) {
      expect([entry, hook(late, [entry]).decision]).toEqual([entry, hook(early, [entry]).decision]);
      expect(hook(late, [entry]).decision).toBeUndefined();
    }
    expect(last(hook(late))).toMatchObject({ threats: [ESC, GFP], extraSignals: [GFP, ESC].sort() });
  }, 60_000);
  it.each([[0], [1]])('a self-protection signal in later group %i is held', (at) => {
    const command = at === 0 ? twoGroups(guarded(), PUSH) : twoGroups(PUSH, guarded());
    for (const enforce of [true, false]) expect(hook(command, [FLOOR, GFP], 'default', enforce).decision).toBe('ask');
  });
  it('a further stronger script is in both', () => {
    expect(last(hook(eightThen(TEXT, MARK)))).toMatchObject({ threats: [ESC], extraSignals: [ESC] });
  });
  it('a call with nothing further has no such field', () => {
    expect('extraSignals' in last(hook('bash ./mark.sh'))).toBe(false);
  });
  it.each([['default', true], ['default', false], ['bypassPermissions', true]] as Array<[string, boolean]>)(
    'every row of one call carries it: mode %s, enforce %s', (mode, enforce) => {
      const { rows } = hook(eightThen(MARK, PUSH), [], mode, enforce);
      expect(rows.length).toBeGreaterThan(1);
      expect(rows.map(r => [r.action, r.outcome, r.extraSignals])).toEqual(rows.map(r => [r.action, r.outcome, [GFP]]));
    });
  it('the denial record carries it', () => {
    hook(eightThen(MARK, PUSH), [], 'bypassPermissions');
    const denials = fs.readFileSync(path.join(home, '.shieldcortex', 'denials.jsonl'), 'utf8').trim().split('\n');
    expect(JSON.parse(denials.at(-1)!)).toMatchObject({ signals: [ESC], extraSignals: [GFP] });
  });
  it('first scripts clean: an entry for the further signal releases the call, as configured', () => {
    const r = hook(eightThen(TEXT, PUSH), [GFP]);
    expect(r.decision).toBeUndefined();
    expect(last(r)).toMatchObject({ outcome: 'approved', threats: [GFP], extraSignals: [GFP] });
  });
  it('enforce off: an entry for a further signal only leaves the outcome a warning, not a release', () => {
    const r = hook(eightThen(MARK, PUSH), [GFP], 'default', false);
    expect(last(r)).toMatchObject({ outcome: 'warned', threats: [ESC], extraSignals: [GFP] });
    expect(last(hook(eightThen(MARK, PUSH), [ESC], 'default', false)).outcome).toBe('approved');
  });
  it('enforce off: an ordinary further signal warns as it does in script 1', () => {
    put('ninth.sh', PUSH);
    const one = hook('bash ./ninth.sh', [], 'default', false);
    const nine = hook(eightThen(TEXT, PUSH), [], 'default', false);
    const seen = (r: typeof one) => ({ decision: r.decision, action: last(r).action, outcome: last(r).outcome, threats: last(r).threats });
    expect(seen(nine)).toEqual(seen(one));
    expect(seen(nine)).toMatchObject({ outcome: 'warned', threats: [GFP] });
  });
  it.each(BOTH)('a further self-protection signal is held, enforce %s, with and without entries', (enforce) => {
    for (const first of [TEXT, MARK]) for (const entries of [[], [FLOOR], [ESC, FLOOR]]) {
      const r = hook(eightThen(first, guarded()), entries, 'default', enforce);
      expect({ first, entries, decision: r.decision }).toEqual({ first, entries, decision: 'ask' });
      expect(last(r).threats).toContain(FLOOR);
      expect(last(r).extraSignals).toEqual([FLOOR]);
    }
  }, 60_000);
});

describe('the OpenClaw interceptor', () => {
  const realNow = seam.now;
  beforeEach(() => { seam.now = () => 0; });
  afterEach(() => { seam.now = realNow; });
  const last = (r: { rows: Array<Record<string, unknown>> }): Record<string, unknown> => r.rows.at(-1)!;
  async function call(command: string, autoApprove: string[] = [], enforce = true, more: Record<string, unknown> = {}, options: Record<string, unknown> = {}) {
    const rows: Array<Record<string, unknown>> = [];
    let asked = 0;
    const interceptor = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce, autoApprove }, logger: { info: () => {}, warn: () => {} } } as never,
      (() => { throw new Error('the memory pipeline is not part of this call'); }) as never,
      { evaluateToolCall: evaluateToolCall as never, onAuditEntry: (e: unknown) => { rows.push(e as Record<string, unknown>); }, ...options } as never,
    );
    const outcome = await interceptor.handleToolCall({
      toolName: 'exec', arguments: { command, ...more }, cwd: work, sessionId: 'session',
      requireApproval: async () => { asked++; return false; },
    } as never).then(() => 'ran', () => 'denied');
    return { asked, outcome, rows };
  }

  it.each(HELD)('asks on %s and writes the row', async (_name, command) => {
    const { asked, outcome, rows } = await call(command());
    expect({ asked, outcome }).toEqual({ asked: 1, outcome: 'denied' });
    expect(rows.some(r => (r.threats as string[]).includes(ESC))).toBe(true);
  });

  it('records a 257-script call without script text or a full path', async () => {
    const { asked, outcome, rows } = await call(past256());
    expect({ asked, outcome }).toEqual({ asked: 0, outcome: 'ran' });
    expect(rows).toHaveLength(1);
    expect(rows[0]!.threats).toEqual([OPAQUE]);
    expect(JSON.stringify(rows[0])).not.toMatch(/distinctive-script-text/);
    expect(JSON.stringify(rows[0])).not.toContain(work);
  });

  it('an entry that matches only a further script does not release the call', async () => {
    put('ninth.sh', 'git push --force\n');
    const { asked } = await call(['bash ./mark.sh', ...seq(7), 'bash ./ninth.sh'].join('; '), ['git-force-push']);
    expect(asked).toBe(1);
  });

  it('a further tied signal is on the row by name, and not among its threats', async () => {
    const row = last(await call(eightThen(MARK, PUSH)));
    expect(row).toMatchObject({ threats: [ESC], extraSignals: [GFP] });
  });
  it('two groups: an entry for either signal releases the call, as with both in the first eight', async () => {
    const late = twoGroups(MARK, PUSH);
    for (const entry of [ESC, GFP]) {
      const outcomes = [await call(late, [entry]), await call('bash ./one.sh; bash ./two.sh', [entry])].map(r => [r.asked, r.outcome]);
      expect([entry, ...outcomes]).toEqual([entry, [0, 'ran'], [0, 'ran']]);
    }
  });
  it.each([[0], [1]])('a self-protection signal in later group %i is held', async (at) => {
    const command = at === 0 ? twoGroups(guarded(), PUSH) : twoGroups(PUSH, guarded());
    for (const enforce of [true, false]) expect((await call(command, [FLOOR, GFP], enforce)).asked).toBe(1);
  });
  it('a further stronger script is in both, and an allowed call records its unread mark', async () => {
    expect(last(await call(eightThen(TEXT, MARK)))).toMatchObject({ threats: [ESC], extraSignals: [ESC] });
    expect(last(await call(past256()))).toMatchObject({ threats: [OPAQUE], extraSignals: [OPAQUE] });
  });
  it('an entry for persistence alone does not release a durable exec of 16 files, all read', async () => {
    put('a.sh', seq(7).join('\n'));
    put('b.sh', seq(14).slice(7).join('\n'));
    const command = 'bash ./a.sh; bash ./b.sh';
    expect(await call(command, ['persistence-risk'], true, { durable: true })).toMatchObject({ asked: 1, outcome: 'denied' });
    // Control: with one script, all read by the first evaluation, the entry covers the call.
    expect(await call('bash ./e1.sh', ['persistence-risk'], true, { durable: true })).toMatchObject({ asked: 0, outcome: 'ran' });
  });
  // The first scripts hold the call for a lower-tier name, or for that name
  // beside another one, and a further script adds a stronger find.
  describe('an entry for the stronger further signal alone', () => {
    const benign = { assessment: 'benign' as const, confidence: 0.99, inContext: true, injectionSuspected: false };
    /** The broker with a judge that always says benign, or one that pre-clears all it is shown. */
    const broker = (all: boolean): { broker: BrokerRuntime } => ({ broker: {
      config: normaliseBrokerConfig({ enabled: true }),
      runJudge: (async () => benign) as unknown as BrokerRuntime['runJudge'],
      brokerDecision: ((input: Parameters<typeof brokerDecision>[0]) => {
        const d = brokerDecision({ ...input, judge: benign });
        return all ? { ...d, outcome: 'pre_clear', reason: 'test shim' } : d;
      }) as unknown as BrokerRuntime['brokerDecision'],
      timeoutOutcome: timeoutOutcome as unknown as BrokerRuntime['timeoutOutcome'],
    } });
    const tainted = { sessionTaint: () => ({ reason: 'test' }) };
    /** Two parents of seven scripts each, the last of them `body`: more than the first evaluation reads. */
    const sixteen = (body: string): string => {
      put('last.sh', body);
      put('a.sh', seq(7).join('\n'));
      put('b.sh', [...seq(13).slice(7), 'bash ./last.sh'].join('\n'));
      return 'bash ./a.sh; bash ./b.sh';
    };
    const nine = (body: string): string => `mv ./x ./y; ${eightThen(TEXT, body)}`;
    const INSTALL = 'pip install left-pad\n';

    it.each<[string, string, (body: string) => string, string, string]>([
      ['a move', 'move-or-copy', nine, ESC, MARK],
      ['a move, and an install the broker may clear', 'move-or-copy', nine, 'install-package', INSTALL],
      ['the unread mark', OPAQUE, sixteen, ESC, MARK],
      ['the unread mark, and an install', OPAQUE, sixteen, 'install-package', INSTALL],
    ])('tainted session, held for %s: no entry and no broker releases it', async (_name, minor, build, strong, body) => {
      // Control: without the find, the entry for the minor name covers the call and the other one does not.
      const without = build(TEXT);
      expect(await call(without, [minor], true, {}, tainted)).toMatchObject({ asked: 0, outcome: 'ran' });
      expect(await call(without, [strong], true, {}, tainted)).toMatchObject({ asked: 1, outcome: 'denied' });
      const command = build(body);
      for (const entries of [[], [strong], [minor], [minor, strong]]) for (const more of [{}, broker(false), broker(true)]) {
        const r = await call(command, entries, true, {}, { ...tainted, ...more });
        expect([entries, r.asked, r.outcome]).toEqual([entries, 1, 'denied']);
        expect(last(r)).toMatchObject({ escalated: { from: 'require_approval', to: 'block' }, extraSignals: expect.arrayContaining([strong]) });
      }
    });
    it('durable exec with an unread mark: every name has to be covered', async () => {
      const command = sixteen(MARK);
      for (const entries of [[ESC], [OPAQUE], ['persistence-risk'], [ESC, 'persistence-risk'], [ESC, OPAQUE]]) {
        for (const more of [{}, broker(false)]) {
          const r = await call(command, entries, true, { durable: true }, more);
          expect([entries, r.asked, r.outcome]).toEqual([entries, 1, 'denied']);
        }
      }
      expect(await call(command, [ESC, OPAQUE, 'persistence-risk'], true, { durable: true })).toMatchObject({ asked: 0, outcome: 'ran' });
    });
  });
  it('the value-free row of an exec held for persistence carries it', async () => {
    const r = await call([...seq(8), 'bash ./gone.sh'].join('; '), [], true, { durable: true });
    expect(r.asked).toBe(1);
    const row = last(r);
    expect(row.extraSignals).toEqual([OPAQUE]);
    expect(row.threats).toEqual(expect.arrayContaining(['persistence-risk', OPAQUE]));
    expect('matches' in row).toBe(false);
    expect(JSON.stringify(row)).not.toContain(work);
  });
  it('a call with nothing further has no such field', async () => {
    expect('extraSignals' in last(await call('bash ./mark.sh'))).toBe(false);
  });
  it('first scripts clean: an entry for the further signal releases the call, as configured', async () => {
    const r = await call(eightThen(TEXT, PUSH), [GFP]);
    expect({ asked: r.asked, outcome: r.outcome }).toEqual({ asked: 0, outcome: 'ran' });
    expect(last(r)).toMatchObject({ threats: [GFP], extraSignals: [GFP] });
  });
  it('enforce off: an entry for a further signal only leaves the outcome a warning, not a release', async () => {
    expect(last(await call(eightThen(MARK, PUSH), [GFP], false))).toMatchObject({ outcome: 'warned', threats: [ESC], extraSignals: [GFP] });
    expect(last(await call(eightThen(MARK, PUSH), [ESC], false)).outcome).not.toBe('warned');
  });
  it('enforce off: an ordinary further signal warns as it does in script 1', async () => {
    put('ninth.sh', PUSH);
    const one = await call('bash ./ninth.sh', [], false);
    const nine = await call(eightThen(TEXT, PUSH), [], false);
    const seen = (r: typeof one) => ({ ran: r.outcome, action: last(r).action, outcome: last(r).outcome, threats: last(r).threats });
    expect(seen(nine)).toEqual(seen(one));
    expect(seen(nine)).toMatchObject({ ran: 'ran', outcome: 'warned', threats: [GFP] });
  });
  it.each(BOTH)('a further self-protection signal is held, enforce %s, with and without entries', async (enforce) => {
    for (const first of [TEXT, MARK]) for (const entries of [[], [FLOOR], [ESC, FLOOR]]) {
      const r = await call(eightThen(first, guarded()), entries, enforce);
      expect({ first, entries, asked: r.asked, outcome: r.outcome }).toEqual({ first, entries, asked: 1, outcome: 'denied' });
      expect(r.rows.some(x => (x.threats as string[]).includes(FLOOR) && (x.extraSignals as string[]).includes(FLOOR))).toBe(true);
    }
  });
});
