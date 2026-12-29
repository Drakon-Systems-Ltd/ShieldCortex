/**
 * A call held because the clock left a further script unjudged (see
 * guard-script-reads-time.test.ts), through the Claude Code hook and the
 * OpenClaw interceptor: no `autoApprove` entry and no broker pre-clear
 * releases it. The same call, checked in full, is released as before.
 *
 * Nothing in the scripts is ever executed.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { requireFreshBuiltArtefacts } from '../../../__tests__/built-artefact-freshness.js';
import { createInterceptor, DEFAULT_CONFIG, PROMPT_ONLY_SIGNALS, type BrokerRuntime } from '../../../../plugins/openclaw/interceptor.js';
import { brokerDecision, timeoutOutcome } from '../approval-broker.js';
import { runJudge } from '../approval-judge.js';
import { normaliseBrokerConfig } from '../broker-config.js';
import { __furtherJudgingForTest as seam, evaluateToolCall } from '../tool-action-guard.js';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..', '..');
const TIME = 'script-check-time-limit';
const OPAQUE = 'opaque-script-invocation';
const ESC = 'privilege-escalation';
const LISTS: string[][] = [[TIME], [OPAQUE], [ESC], ['privilege_escalation'], ['script'], ['exec'], [''], [TIME, OPAQUE, ESC, 'exec', '']];

let root: string, home: string, work: string;
beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sc-reads-time-')));
  home = path.join(root, 'home');
  work = path.join(root, 'work');
  fs.mkdirSync(path.join(home, '.shieldcortex'), { recursive: true });
  fs.mkdirSync(work);
  for (let i = 1; i <= 24; i++) fs.writeFileSync(path.join(work, `e${i}.sh`), 'echo distinctive-script-text\n');
  fs.writeFileSync(path.join(work, 'mark.sh'), 'sudo true\n');
});
afterEach(() => { fs.rmSync(root, { recursive: true, force: true }); });

const clean = Array.from({ length: 24 }, (_, i) => `bash ./e${i + 1}.sh`).join('; ');
const marked = `bash ./mark.sh; ${clean}`;

describe('the Claude Code hook', () => {
  const IRON = path.join(REPO, 'dist', 'defence', 'iron-dome');
  beforeAll(() => requireFreshBuiltArtefacts({
    repoRoot: REPO,
    sources: [path.join(REPO, 'src/defence/iron-dome/tool-action-guard.ts')],
    artefacts: [path.join(IRON, 'tool-action-guard.js')],
  }));

  /** A dist whose guard runs out of time in its second evaluation or whose
   *  clock stands still, with a judge that always says benign and a broker that
   *  pre-clears everything it is shown, or the real one. The rest is the real
   *  build. */
  function shimDist(outOfTime: boolean, realBroker = false): string {
    const dist = path.join(root, `dist-${outOfTime}-${realBroker}`);
    const iron = path.join(dist, 'defence', 'iron-dome');
    fs.mkdirSync(iron, { recursive: true });
    const url = (f: string): string => JSON.stringify(pathToFileURL(path.join(IRON, f)).href);
    for (const f of fs.readdirSync(IRON).filter(x => x.endsWith('.js'))) {
      const lines = [`export * from ${url(f)};`];
      if (f === 'tool-action-guard.js') {
        lines.push(`import { __furtherJudgingForTest as seam } from ${url(f)};`,
          'let t = 0, n = 0; seam.now = () => t;', `seam.evaluated = () => { if (++n > 1 && ${outOfTime}) t = 60_000; };`);
      }
      if (f === 'approval-broker.js' && !realBroker) {
        lines.push(`import * as real from ${url(f)};`, 'export function brokerDecision(input) { const d = real.brokerDecision(input);',
          "return { ...d, outcome: 'pre_clear', reason: 'test shim', canAutoApproveOnTimeout: true, audit: { ...d.audit, outcome: 'pre_clear' } }; }");
      }
      if (f === 'approval-judge.js') {
        lines.push("const B = { assessment: 'benign', confidence: 0.99, inContext: true, injectionSuspected: false, rationale: 'test shim' };",
          'export async function runJudge() { return B; }', 'export async function runJudgeDetailed() { return { result: B, timedOut: false, error: null }; }');
      }
      fs.writeFileSync(path.join(iron, f), `${lines.join('\n')}\n`);
    }
    return dist;
  }

  function hook(command: string, dist: string, guard: Record<string, unknown> = {}, mode = 'default') {
    const state = path.join(home, '.shieldcortex');
    fs.rmSync(path.join(state, 'audit'), { recursive: true, force: true });
    fs.writeFileSync(path.join(state, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true, ...guard } }));
    const res = spawnSync(process.execPath, [path.join(REPO, 'scripts/pre-tool-hook.mjs')], {
      input: JSON.stringify({ tool_name: 'Bash', tool_input: { command }, session_id: 'd'.repeat(32), cwd: work, permission_mode: mode }),
      encoding: 'utf8', timeout: 30_000,
      env: { PATH: '/usr/bin:/bin', HOME: home, USERPROFILE: home, SHIELDCORTEX_CONFIG_DIR: state, SHIELDCORTEX_DIST_ROOT: dist },
    });
    expect(res.status).toBe(0);
    const rows = (fs.existsSync(path.join(state, 'audit')) ? fs.readdirSync(path.join(state, 'audit')) : []).filter(f => f.startsWith('realtime-'))
      .flatMap(f => fs.readFileSync(path.join(state, 'audit', f), 'utf8').trim().split('\n').filter(Boolean))
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(r => r.firewallResult === 'ACTION_GUARD' && r.action !== 'notify');
    const out = res.stdout.trim() ? (JSON.parse(res.stdout) as { hookSpecificOutput?: Record<string, string> }).hookSpecificOutput : undefined;
    return { decision: out?.permissionDecision, text: out?.permissionDecisionReason ?? '', rows, stderr: res.stderr };
  }

  it('asks, and writes the signal without script text or a path', () => {
    const { decision, text, rows } = hook(clean, shimDist(true));
    expect(decision).toBe('ask');
    expect(rows).toHaveLength(1);
    expect(rows[0]!.threats).toEqual([TIME, OPAQUE]);
    for (const secret of [work, 'distinctive-script-text']) expect(text + JSON.stringify(rows[0])).not.toContain(secret);
  });

  it('no entry releases it, and with no prompt to raise it is denied', () => {
    const dist = shimDist(true);
    for (const autoApprove of LISTS) {
      for (const command of [clean, marked]) expect([autoApprove, hook(command, dist, { autoApprove }).decision]).toEqual([autoApprove, 'ask']);
    }
    expect(hook(clean, dist, { autoApprove: LISTS.at(-1)! }, 'bypassPermissions').decision).toBe('deny');
  }, 120_000);

  it('a broker that pre-clears does not release it', () => {
    const dist = shimDist(true);
    for (const autoApprove of [[], [ESC]]) expect(hook(marked, dist, { autoApprove, broker: { enabled: true } }).decision).toBe('ask');
  }, 60_000);

  it('the real broker holds a call of 16 files that the first evaluation did not read in full', () => {
    const dist = shimDist(false, true);
    const list = (from: number, n: number): string[] => Array.from({ length: n }, (_, i) => `bash ./e${from + i}.sh`);
    fs.writeFileSync(path.join(work, 'a.sh'), list(1, 7).join('\n'));
    fs.writeFileSync(path.join(work, 'b.sh'), [...list(8, 6), 'bash ./mark.sh'].join('\n'));
    fs.writeFileSync(path.join(work, 'c.sh'), list(8, 7).join('\n'));
    const guard = { broker: { enabled: true }, packageVetting: { enabled: false } };
    for (const [last, extra] of [['b', [ESC]], ['c', undefined]] as const) {
      const r = hook(`pip install ./local-pkg; bash ./a.sh; bash ./${last}.sh`, dist, guard);
      expect([last, r.decision]).toEqual([last, 'ask']);
      expect(r.rows.at(-1)).toMatchObject({ threats: ['install-package', OPAQUE] });
      expect([last, r.rows.at(-1)!.extraSignals]).toEqual([last, extra]);
    }
    // Control: the same broker and judge do pre-clear the install beside one script.
    expect(hook('pip install ./local-pkg; bash ./e1.sh', dist, guard).decision).toBeUndefined();
  }, 60_000);

  it.each([
    ['warn-only', { enforce: false }, 'warned'],
    ['shadow', { readinessGate: true }, 'would_hold'],
  ])('%s: the call goes ahead, and the row and the warning both name the signal', (_mode, guard, outcome) => {
    const r = hook(clean, shimDist(true), guard);
    expect(r.decision).toBeUndefined();
    expect(r.rows.at(-1)).toMatchObject({ outcome, threats: [TIME, OPAQUE] });
    expect(r.stderr).toContain(TIME);
  }, 60_000);

  it('control: checked in full, the same entry and the same broker do release the call', () => {
    const dist = shimDist(false);
    expect(hook(marked, dist).decision).toBe('ask');
    expect(hook(marked, dist, { autoApprove: [ESC] }).decision).toBeUndefined();
    expect(hook(marked, dist, { broker: { enabled: true } }).decision).toBeUndefined();
  }, 60_000);
});

describe('the OpenClaw interceptor', () => {
  let clock = 0, evaluations = 0;
  const realNow = seam.now;
  const outOfTime = (yes: boolean): void => {
    seam.now = () => clock;
    seam.evaluated = () => { if (++evaluations > 1 && yes) clock = 60_000; };
  };
  afterEach(() => { seam.now = realNow; delete seam.evaluated; });

  const preClears = (): BrokerRuntime => ({
    config: normaliseBrokerConfig({ enabled: true }),
    runJudge: runJudge as BrokerRuntime['runJudge'],
    brokerDecision: ((input: Parameters<typeof brokerDecision>[0]) => {
      const d = brokerDecision(input);
      return { ...d, outcome: 'pre_clear', reason: 'test shim', canAutoApproveOnTimeout: true, audit: { ...d.audit, outcome: 'pre_clear' } };
    }) as unknown as BrokerRuntime['brokerDecision'],
    timeoutOutcome: timeoutOutcome as unknown as BrokerRuntime['timeoutOutcome'],
  });
  interface Mode { guard?: Record<string, unknown>; config?: Record<string, unknown>; options?: Record<string, unknown>; attended?: boolean }
  async function call(command: string, autoApprove: string[] = [], broker?: BrokerRuntime, mode: Mode = {}) {
    clock = 0;
    evaluations = 0;
    let asked = 0;
    const rows: Array<Record<string, unknown>> = [];
    const warnings: string[] = [];
    const interceptor = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { ...DEFAULT_CONFIG.actionGuard, enabled: true, enforce: true, autoApprove, ...mode.guard }, ...mode.config, logger: { info: () => {}, warn: (m: string) => { warnings.push(m); } } } as never,
      (() => { throw new Error('the memory pipeline is not part of this call'); }) as never,
      { evaluateToolCall: evaluateToolCall as never, onAuditEntry: (e: unknown) => { rows.push(e as Record<string, unknown>); }, ...(broker ? { broker } : {}), ...mode.options } as never,
    );
    const outcome = await interceptor.handleToolCall({
      toolName: 'exec', arguments: { command }, cwd: work,
      ...(mode.attended === false ? {} : { requireApproval: async () => { asked++; return false; } }),
    } as never).then(() => 'ran', () => 'denied');
    return { asked, outcome, rows, warnings };
  }

  it('the plugin list names the signal', () => { expect(PROMPT_ONLY_SIGNALS).toContain(TIME); });
  it('asks and writes the signal', async () => {
    outOfTime(true);
    const { asked, outcome, rows } = await call(clean);
    expect({ asked, outcome }).toEqual({ asked: 1, outcome: 'denied' });
    expect(rows.at(-1)!.threats).toEqual([TIME, OPAQUE]);
    expect(JSON.stringify(rows)).not.toContain('distinctive-script-text');
  });
  it('no entry and no pre-clear releases it', async () => {
    outOfTime(true);
    for (const command of [clean, marked]) {
      for (const autoApprove of LISTS) expect([autoApprove, (await call(command, autoApprove)).asked]).toEqual([autoApprove, 1]);
      for (const autoApprove of [[], [ESC]]) expect([autoApprove, (await call(command, autoApprove, preClears())).asked]).toEqual([autoApprove, 1]);
    }
  });
  it.each<[string, Mode, string]>([
    ['warn-only', { guard: { enforce: false } }, 'warned'],
    ['shadow', { guard: { readinessGate: true }, options: { readiness: { pin: () => null, resolve: async () => ({ mode: 'shadow' }) } } }, 'would_hold'],
    ['failure policy allow', { config: { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } }, attended: false }, 'failure_allowed'],
  ])('%s: the call goes ahead, and the row names the signal', async (name, mode, outcome) => {
    outOfTime(true);
    const r = await call(clean, [], undefined, mode);
    expect({ asked: r.asked, outcome: r.outcome }).toEqual({ asked: 0, outcome: 'ran' });
    expect(r.rows.at(-1)).toMatchObject({ outcome, threats: [TIME, OPAQUE] });
    // The failure policy writes no warning for any call it allows.
    if (name !== 'failure policy allow') expect(r.warnings.join('\n')).toContain(TIME);
  });
  it('control: checked in full, the same entry and the same broker do release the call', async () => {
    outOfTime(false);
    expect(await call(marked)).toMatchObject({ asked: 1, outcome: 'denied' });
    expect(await call(marked, [ESC])).toMatchObject({ asked: 0, outcome: 'ran' });
    expect(await call(marked, [], preClears())).toMatchObject({ asked: 0, outcome: 'ran' });
  });
});
