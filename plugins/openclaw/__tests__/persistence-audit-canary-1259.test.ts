/**
 * #1259 (Sol blockers on #1260, rounds 2 and 3; Opus N1/N2) — the exec
 * persistence gate never causes a value-bearing audit row the same call would
 * not have written without it, and never removes one it would have written.
 *
 * Before the gate, a benign exec (`ls …`) was an unaudited allow, or at most
 * the name-only drift/native-exec row (#1025/#1031); a sensitive one wrote the
 * #95 recognised-allow row (full preview) unless `auditAllows: false`. The gate
 * puts the same call on the gated path, where a row normally carries a
 * `summariseToolArgs` preview and an #224 `actionKey` built from the command's
 * tokens (dash-prefixed ones kept verbatim). So the projection is decided from
 * the PRE-LIFT verdict and `auditAllows` (`persistenceAuditProjection`).
 *
 * This suite drives the REAL guard, the REAL interceptor, the REAL binding
 * (`attachEnforcementBinding`, the plugin's own `bindAudit` shape) and, for the
 * package case, the REAL vetter (`vetToolCall` against a fixture registry, so
 * `package-vetting` is the vetter's own annotation). It reads every row as
 * written to the local audit file, the cloud sink and the session-guard index.
 *
 * A verdict that was dangerous on its own merits keeps its normal row; that is
 * pinned here too, so the value-free treatment cannot quietly widen.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  createInterceptor,
  DEFAULT_CONFIG,
  persistenceAuditProjection,
  type InterceptAuditEntry,
  type ReadinessRuntime,
  type ResolvedReadinessLike,
} from '../interceptor.js';
import { evaluateToolCall } from '../../../src/defence/iron-dome/tool-action-guard.js';
import { setNativeHostVersion } from '../../../src/defence/iron-dome/tool-input-schema.js';
import { attachEnforcementBinding } from '../../../src/defence/iron-dome/enforcement-binding.js';
import { applyVettingToVerdict, vetToolCall } from '../../../src/defence/iron-dome/package-vetting.js';

// Synthetic; never a real credential. Distinctive so a substring hit is unambiguous.
const CANARY = 'scCanary1259PqA7wZ3xN8vB2kL6';
const SESSION = 'agent-session';
const KEY = 'sc-0123456789abcdef';

const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 },
  sensitivity: { level: 'INTERNAL' },
  fragmentation: null,
  auditId: 1,
});

let root: string;
let auditDir: string;
let prevAudit: string | undefined;

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1259-canary-')));
  auditDir = path.join(root, 'audit');
  prevAudit = process.env.SHIELDCORTEX_AUDIT_DIR;
  process.env.SHIELDCORTEX_AUDIT_DIR = auditDir;
  // The reporting host: `background: true` is persistence there.
  setNativeHostVersion('openclaw', '2026.12.10');
});
afterEach(() => {
  setNativeHostVersion('openclaw', null);
  if (prevAudit === undefined) delete process.env.SHIELDCORTEX_AUDIT_DIR;
  else process.env.SHIELDCORTEX_AUDIT_DIR = prevAudit;
  fs.rmSync(root, { recursive: true, force: true });
});

/** Every row the interceptor appended to the local audit file, raw lines. */
function durableLines(): string[] {
  if (!fs.existsSync(auditDir)) return [];
  return fs.readdirSync(auditDir)
    .filter((n) => /^realtime-.*\.jsonl$/.test(n))
    .flatMap((n) => fs.readFileSync(path.join(auditDir, n), 'utf-8').split('\n').filter(Boolean));
}

interface BoundOpts {
  auditAllows?: boolean;
  readiness?: ReadinessRuntime;
  tainted?: boolean;
  vetting?: boolean;
  broker?: unknown;
}

function bound(enforce: boolean, autoApprove: string[] = [], o: BoundOpts = {}) {
  const sink: InterceptAuditEntry[] = [];
  const indexed: InterceptAuditEntry[] = [];
  const i = createInterceptor(
    {
      ...DEFAULT_CONFIG,
      actionGuard: {
        enabled: true, enforce, autoApprove,
        ...(o.auditAllows === false ? { auditAllows: false } : {}),
        ...(o.readiness ? { readinessGate: true } : {}),
      },
      logger: { info: () => {}, warn: () => {} },
    } as never,
    okPipeline as never,
    {
      evaluateToolCall: evaluateToolCall as never,
      ...(o.readiness ? { readiness: o.readiness } : {}),
      ...(o.tainted ? { sessionTaint: () => ({ reason: 'injection seen earlier (test)' }) } : {}),
      ...(o.broker ? { broker: o.broker } : {}),
      // The REAL vetter against a fixture registry (no network).
      ...(o.vetting ? {
        packageVetting: {
          vet: (tool: string, args: Record<string, unknown>) => vetToolCall(tool, args, { fetchImpl: fixtureRegistry, nowMs: NOW, stateDir: path.join(root, 'vet-state') }),
          apply: applyVettingToVerdict,
        },
      } : {}),
      onAuditEntry: (e: InterceptAuditEntry) => sink.push(e),
      sessionGuard: { keyFor: (id: string | undefined) => (id === SESSION ? KEY : null), index: (e: InterceptAuditEntry) => { indexed.push(e); } },
      bindAudit: (entry: InterceptAuditEntry, args?: Record<string, unknown>) => attachEnforcementBinding(entry, {
        plane: 'action_guard',
        hookName: 'before_tool_call',
        pluginId: 'shieldcortex-realtime',
        tool: entry.tool,
        args: args ?? {},
        home: root,
      }),
    } as never,
  );
  return { i, sink, indexed };
}

/** The canary in the command (a dash-prefixed token the binding keeps), the title and the workdir. */
function argsFor(shape: 'durable' | 'background', command = `ls --format=${CANARY}`): Record<string, unknown> {
  return {
    command,
    title: `label ${CANARY}`,
    workdir: `/tmp/${CANARY}`,
    ...(shape === 'durable' ? { durable: true } : { background: true }),
  };
}

const SHAPES = ['durable', 'background'] as const;

/** The #224 action key the real binding gives `exec` with no arguments at all. */
const EMPTY_ARGS_ACTION_KEY = () => attachEnforcementBinding({ tool: 'exec' }, {
  plane: 'action_guard', hookName: 'before_tool_call', pluginId: 'shieldcortex-realtime',
  tool: 'exec', args: {}, home: root,
}).actionKey;

// ── fixture registry for the real vetter ─────────────────────────────────────
// One npm package whose only release is 11 h old: the vetter's `new-version`
// finding — substantive, NOT malicious, so it adds `package-vetting` and changes
// neither decision nor severity (package-vetting.ts `applyVettingToVerdict`).
const NOW = Date.parse('2026-11-05T12:00:00Z');
const FRESH = 'fresh-lib';
const freshTime = new Date(NOW - 11 * 3_600_000).toISOString();
// And one package OSV lists as known malicious (a synthetic MAL- id): the
// vetter turns that into a catastrophic block on its own merits.
const MAL = 'evil-lib';
const MAL_ID = 'MAL-2026-90001';
const malTime = new Date(NOW - 40 * 24 * 3_600_000).toISOString();
async function fixtureRegistry(url: string, init?: { method?: string; body?: string }) {
  const json = (body: unknown, status = 200) => ({ ok: status < 400, status, json: async () => body });
  const malVuln = { vulns: [{ id: MAL_ID, modified: '2026-11-05T00:00:00Z' }] };
  if (url === 'https://api.osv.dev/v1/querybatch') {
    const { queries } = JSON.parse(init!.body!) as { queries: Array<{ package: { name: string } }> };
    return json({ results: queries.map((q) => (q.package.name === MAL ? malVuln : {})) });
  }
  if (url === 'https://api.osv.dev/v1/query') {
    const q = JSON.parse(init!.body!) as { package: { name: string } };
    return json(q.package.name === MAL ? malVuln : {});
  }
  if (url.startsWith('https://api.osv.dev/v1/vulns/')) return json({ id: MAL_ID, aliases: [] });
  if (url === `https://registry.npmjs.org/${MAL}`) {
    return json({ 'dist-tags': { latest: '1.0.3' }, versions: { '1.0.3': { name: MAL, version: '1.0.3' } }, time: { '1.0.3': malTime } });
  }
  if (url === `https://registry.npmjs.org/${MAL}/1.0.3`) return json({ name: MAL, version: '1.0.3', time: malTime });
  if (url === `https://registry.npmjs.org/${FRESH}`) {
    return json({ 'dist-tags': { latest: '3.5.0' }, versions: { '3.5.0': { name: FRESH, version: '3.5.0' } }, time: { '3.5.0': freshTime } });
  }
  if (url === `https://registry.npmjs.org/${FRESH}/3.5.0`) return json({ name: FRESH, version: '3.5.0', time: freshTime });
  return json({}, 404);
}

// ── a readiness runtime that reports a chosen resolution ─────────────────────
const PIN = { adapter: 'openclaw', policy: 'pol-1259' };
function readinessReporting(resolved: ResolvedReadinessLike): ReadinessRuntime {
  return {
    resolve: () => resolved,
    pin: () => PIN,
    channelConfigured: () => false,
    recordReach: () => {},
    newAttemptId: () => 'attempt-1259',
    describeDemotion: () => 'demoted (test)',
    describeStart: () => 'started (test)',
    announce: async () => null,
  };
}

async function settle(p: Promise<unknown>): Promise<'resolved' | 'rejected'> {
  try { await p; return 'resolved'; } catch { return 'rejected'; }
}

/** The rows a call appended, with the canary checked in every place a row is persisted. */
function rowsSince(before: number, b: ReturnType<typeof bound>) {
  const lines = durableLines().slice(before);
  return { lines, rows: lines.map((l) => JSON.parse(l) as InterceptAuditEntry & Record<string, unknown>), b };
}

function expectNoCanary(lines: string[], b: ReturnType<typeof bound>) {
  expect(lines.length).toBeGreaterThan(0);
  for (const text of [...lines, JSON.stringify(b.sink), JSON.stringify(b.indexed)]) expect(text).not.toContain(CANARY);
}

describe('controls: the leak path is reachable, and the calls are lifted ONLY by persistence', () => {
  it('the binding keeps the command canary verbatim when it is handed the args', () => {
    const key = attachEnforcementBinding({ tool: 'exec' }, {
      plane: 'action_guard', hookName: 'before_tool_call', pluginId: 'shieldcortex-realtime',
      tool: 'exec', args: argsFor('durable'), home: root,
    }).actionKey;
    expect(key).toContain(CANARY);
  });

  it.each(SHAPES)('%s: benign without the persistence field, lifted with it', (shape) => {
    const plain = { ...argsFor(shape) };
    delete plain.durable;
    delete plain.background;
    expect(evaluateToolCall('exec', plain)).toMatchObject({ decision: 'allow', severity: 'benign' });
    const v = evaluateToolCall('exec', argsFor(shape));
    expect(v).toMatchObject({
      decision: 'require_approval', severity: 'dangerous',
      persistenceLift: { decision: 'allow', severity: 'benign', signals: [] },
    });
  });
});

describe.each(SHAPES)('a benign %s exec writes no argument value to any persisted row', (shape) => {
  it('watch-only warning row: preview and actionKey are value-free', async () => {
    const b = bound(false);
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION }))).toBe('resolved');
    const { lines, rows } = rowsSince(before, b);
    const warn = rows.filter((r) => r.outcome === 'warned');
    expect(warn).toHaveLength(1);
    expect(warn[0]!.preview).toBe('exec :: persistence');
    expect(warn[0]!.threats).toContain('persistence-risk');
    expect(typeof warn[0]!.actionKey).toBe('string');
    expect(String(warn[0]!.actionKey).length).toBeGreaterThan(0);
    expect(String(warn[0]!.actionKey)).not.toContain(CANARY);
    expectNoCanary(lines, b);
  });

  it.each([
    ['approved', true],
    ['denied', false],
  ])('enforce, operator answer %s: the approval-outcome row is value-free', async (outcome, answer) => {
    const b = bound(true);
    const before = durableLines().length;
    let asked = 0;
    const settled = await settle(b.i.handleToolCall({
      toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION,
      requireApproval: async () => { asked += 1; return answer; },
    }));
    expect(asked).toBe(1);
    expect(settled).toBe(answer ? 'resolved' : 'rejected');
    const { lines, rows } = rowsSince(before, b);
    const row = rows.find((r) => r.outcome === outcome);
    expect(row).toBeDefined();
    expect(row!.preview).toBe('exec :: persistence');
    expect(typeof row!.actionKey).toBe('string');
    expect(String(row!.actionKey).length).toBeGreaterThan(0);
    expect(String(row!.actionKey)).not.toContain(CANARY);
    expectNoCanary(lines, b);
  });

  it('enforce, unattended (failure-policy denial) row is value-free', async () => {
    const b = bound(true);
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION }))).toBe('rejected');
    const { lines, rows } = rowsSince(before, b);
    expect(rows.some((r) => r.outcome === 'failure_denied')).toBe(true);
    expectNoCanary(lines, b);
  });

  it('enforce, released by an autoApprove grant: the approved row is value-free', async () => {
    const b = bound(true, ['persistence-risk']);
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION }))).toBe('resolved');
    const { lines, rows } = rowsSince(before, b);
    expect(rows.some((r) => r.outcome === 'approved')).toBe(true);
    expectNoCanary(lines, b);
  });
});

describe('a verdict that was dangerous on its own merits keeps its normal row (unchanged)', () => {
  it.each(SHAPES)('%s + a file delete: the preview still names the command, as before this PR', async (shape) => {
    const args = argsFor(shape, `rm /home/u/${CANARY}.txt`);
    const v = evaluateToolCall('exec', args);
    expect(v.signals).toEqual(expect.arrayContaining(['file-delete', 'persistence-risk']));
    expect(v.persistenceLift).toBeUndefined();
    expect(persistenceAuditProjection(v, { auditAllows: false, tainted: false, liftIntact: true })).toBe('normal');
    const b = bound(false);
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: args, sessionId: SESSION }))).toBe('resolved');
    const { rows } = rowsSince(before, b);
    const warn = rows.find((r) => r.outcome === 'warned');
    expect(warn).toBeDefined();
    expect(warn!.preview).toContain(CANARY);
  });
});

// ── Sol P2-1 / Opus N1: the projection follows the PRE-LIFT verdict ─────────

describe('persistenceAuditProjection: decided from the pre-lift verdict, auditAllows and taint', () => {
  const lift = (severity: 'benign' | 'sensitive') => ({ persistenceLift: { decision: 'allow', severity, signals: [] } });
  it.each([
    ['benign, auditAllows on', 'benign', true, false, true, 'value-free'],
    ['benign, auditAllows off', 'benign', false, false, true, 'value-free'],
    ['benign, tainted (taint leaves benign alone)', 'benign', true, true, true, 'value-free'],
    ['sensitive, auditAllows on (#95 row)', 'sensitive', true, false, true, 'evidence'],
    ['sensitive, auditAllows off', 'sensitive', false, false, true, 'value-free'],
    ['sensitive, auditAllows off, tainted (taint asks on its own)', 'sensitive', false, true, true, 'evidence'],
    ['re-gated after the guard (malicious package)', 'benign', true, false, false, 'normal'],
  ] as const)('%s', (_l, sev, auditAllows, tainted, liftIntact, want) => {
    expect(persistenceAuditProjection(lift(sev), { auditAllows, tainted, liftIntact })).toBe(want);
  });
  it('no lift → normal', () => {
    expect(persistenceAuditProjection({}, { auditAllows: false, tainted: false, liftIntact: true })).toBe('normal');
  });
});

// `--otp` is an npm option; `--tag-note` is one npm does not define (the original #1259 input). Both must keep the finding.
const OPTS = ['--otp', '--tag-note'];
// An option npm does not define leaves the version unconfirmed, so the audit summary also carries the honest `unchecked` marker
// next to the findings (the signal, threats and every other field are identical to main's).
const kindsWith = (opt: string, kinds: string[]) => (opt === '--tag-note' ? ['unchecked', ...kinds] : kinds);

describe.each(SHAPES)('%s + a non-malicious package-vetting finding from the REAL vetter', (shape) => {
  it('benign npx call: watch-only and enforce rows are value-free; the vetting signal stays on the verdict', async () => {
    const args = argsFor(shape, `npx ${FRESH} --label=${CANARY}`);
    const plain = { ...args }; delete plain.durable; delete plain.background;
    expect(evaluateToolCall('exec', plain)).toMatchObject({ decision: 'allow', severity: 'benign' });

    const w = bound(false, [], { vetting: true });
    const before = durableLines().length;
    expect(await settle(w.i.handleToolCall({ toolName: 'exec', arguments: args, sessionId: SESSION }))).toBe('resolved');
    const { lines, rows } = rowsSince(before, w);
    const warn = rows.find((r) => r.outcome === 'warned')!;
    expect(warn.preview).toBe('exec :: persistence');
    expect(warn.threats).toEqual(expect.arrayContaining(['persistence-risk', 'package-vetting']));
    expect(warn.packageVetting).toBeUndefined();
    expectNoCanary(lines, w);
    for (const l of lines) expect(l).not.toContain(FRESH);

    const e = bound(true, [], { vetting: true });
    const before2 = durableLines().length;
    let prompt = '';
    expect(await settle(e.i.handleToolCall({
      toolName: 'exec', arguments: args, sessionId: SESSION,
      requireApproval: async (p: string) => { prompt = p; return true; },
    }))).toBe('resolved');
    // The card still carries the vetting reason (policy and the card keep it).
    expect(prompt).toContain('published 11 h ago');
    const r2 = rowsSince(before2, e);
    expect(r2.rows.find((r) => r.outcome === 'approved')!.preview).toBe('exec :: persistence');
    expectNoCanary(r2.lines, e);
  });

  it.each(OPTS)('sensitive install, auditAllows:false (main wrote no row): value-free (%s)', async (opt) => {
    const args = argsFor(shape, `npm install ${FRESH} ${opt}=${CANARY}`);
    const b = bound(false, [], { vetting: true, auditAllows: false });
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: args, sessionId: SESSION }))).toBe('resolved');
    const { lines, rows } = rowsSince(before, b);
    expect(rows.find((r) => r.outcome === 'warned')!.preview).toBe('exec :: persistence');
    expectNoCanary(lines, b);
  });

  it.each(OPTS)('sensitive install, auditAllows on (main wrote the #95 row): the normal evidence is kept (%s)', async (opt) => {
    const args = argsFor(shape, `npm install ${FRESH} ${opt}=${CANARY}`);
    const b = bound(false, [], { vetting: true });
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: args, sessionId: SESSION }))).toBe('resolved');
    const warn = rowsSince(before, b).rows.find((r) => r.outcome === 'warned')!;
    expect(warn.preview).toContain(CANARY);
    expect(warn.threats).toEqual(expect.arrayContaining(['persistence-risk', 'package-vetting', 'local-package-install']));
    expect(warn.packageVetting?.[0]).toMatchObject({ name: FRESH, kinds: kindsWith(opt, ['new-version']) });
  });
});

describe.each(SHAPES)('%s + a sensitive command (`mv`) on a 2026.12.10 host', (shape) => {
  const args = () => argsFor(shape, `mv --suffix=${CANARY} a.txt b.txt`);

  it('the pre-lift verdict is sensitive and recorded on the lift', () => {
    expect(evaluateToolCall('exec', args()).persistenceLift).toMatchObject({ decision: 'allow', severity: 'sensitive', signals: ['move-or-copy'] });
  });

  it('auditAllows on: main-equivalent evidence (full preview, sensitive rule name) on watch-only and enforce rows', async () => {
    // What main wrote for the same call without the field: the #95 row.
    const plain = args(); delete plain.durable; delete plain.background;
    const m = bound(false);
    const mBefore = durableLines().length;
    await settle(m.i.handleToolCall({ toolName: 'exec', arguments: plain, sessionId: SESSION }));
    const mainRow = rowsSince(mBefore, m).rows.find((r) => r.outcome === 'allowed')!;
    expect(mainRow.preview).toContain(CANARY);
    expect(mainRow.threats).toContain('move-or-copy');

    const w = bound(false);
    const before = durableLines().length;
    await settle(w.i.handleToolCall({ toolName: 'exec', arguments: args(), sessionId: SESSION }));
    const warn = rowsSince(before, w).rows.find((r) => r.outcome === 'warned')!;
    // Main's preview, plus the persistence field the call also carries.
    expect(warn.preview.startsWith(mainRow.preview)).toBe(true);
    expect(warn.threats).toEqual(expect.arrayContaining(['persistence-risk', 'move-or-copy']));
    expect(String(mainRow.actionKey)).toContain(CANARY);
    expect(String(warn.actionKey)).toContain(CANARY);

    const e = bound(true);
    const before2 = durableLines().length;
    await settle(e.i.handleToolCall({ toolName: 'exec', arguments: args(), sessionId: SESSION, requireApproval: async () => false }));
    const denied = rowsSince(before2, e).rows.find((r) => r.outcome === 'denied')!;
    expect(denied.preview.startsWith(mainRow.preview)).toBe(true);
    expect(denied.threats).toContain('move-or-copy');
  });

  it('auditAllows off: value-free on watch-only and enforce rows', async () => {
    const w = bound(false, [], { auditAllows: false });
    const before = durableLines().length;
    await settle(w.i.handleToolCall({ toolName: 'exec', arguments: args(), sessionId: SESSION }));
    const r = rowsSince(before, w);
    const warn = r.rows.find((x) => x.outcome === 'warned')!;
    expect(warn.preview).toBe('exec :: persistence');
    // Rule names may ride along — names only.
    expect(warn.threats).toEqual(expect.arrayContaining(['persistence-risk', 'move-or-copy']));
    expectNoCanary(r.lines, w);

    const e = bound(true, [], { auditAllows: false });
    const before2 = durableLines().length;
    await settle(e.i.handleToolCall({ toolName: 'exec', arguments: args(), sessionId: SESSION, requireApproval: async () => true }));
    const r2 = rowsSince(before2, e);
    expect(r2.rows.find((x) => x.outcome === 'approved')!.preview).toBe('exec :: persistence');
    expectNoCanary(r2.lines, e);
  });

  it('auditAllows off but the session is tainted (taint alone makes it an ask): evidence kept', async () => {
    const e = bound(true, [], { auditAllows: false, tainted: true });
    const before = durableLines().length;
    await settle(e.i.handleToolCall({ toolName: 'exec', arguments: args(), sessionId: SESSION, requireApproval: async () => false }));
    const rows = rowsSince(before, e).rows;
    expect(rows.find((x) => x.outcome === 'denied' || x.outcome === 'auto_denied')!.preview).toContain(CANARY);
  });
});

// ── Sol P2-2 + Opus N2: enforce-when-ready, card decision and broker rows ───

describe.each(SHAPES)('a benign %s exec under enforce-when-ready writes no value in ANY row', (shape) => {
  it.each([
    ['start (shadow)', { mode: 'shadow', transition: null, started: true } as ResolvedReadinessLike, 'start'],
    ['promote', { mode: 'enforcing', transition: 'promote' } as ResolvedReadinessLike, 'promote'],
    ['demote (shadow)', { mode: 'shadow', transition: 'demote', demotionReason: 'test' } as ResolvedReadinessLike, 'demote'],
  ])('%s: the transition notify row keeps session and pin, binds no args', async (_l, resolved, which) => {
    const b = bound(true, [], { readiness: readinessReporting(resolved) });
    const before = durableLines().length;
    await settle(b.i.handleToolCall({ toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION, requireApproval: async () => true }));
    const { lines, rows } = rowsSince(before, b);
    const notify = rows.find((r) => r.action === 'notify')!;
    expect(notify).toBeDefined();
    expect(notify.readinessTransition).toBe(which);
    expect(notify.preview).toBe(`exec :: readiness ${which} notice`);
    expect(notify.readinessPin).toEqual(PIN);
    expect(notify.sessionKey).toBe(KEY);
    expect(notify.actionKey).toBe(EMPTY_ARGS_ACTION_KEY());
    expect(String(notify.actionKey)).not.toContain(CANARY);
    expect(b.indexed.some((r) => r.action === 'notify')).toBe(true);
    if (resolved.mode === 'shadow') {
      const shadow = rows.find((r) => (r as Record<string, unknown>).shadow === true)!;
      expect(shadow).toBeDefined();
      expect(shadow.preview).toBe('exec :: persistence');
      expect(shadow.readinessPin).toEqual(PIN);
    }
    expectNoCanary(lines, b);
  });

  it('control: a dangerous call that triggers a transition still binds its args to the notify row (unchanged)', async () => {
    const b = bound(true, [], { readiness: readinessReporting({ mode: 'shadow', transition: null, started: true }) });
    const before = durableLines().length;
    await settle(b.i.handleToolCall({ toolName: 'exec', arguments: argsFor(shape, `git push --force --repo=${CANARY}`), sessionId: SESSION }));
    const notify = rowsSince(before, b).rows.find((r) => r.action === 'notify')!;
    expect(String(notify.actionKey)).toContain(CANARY);
  });

  it('card decisionAudit (#372) row is value-free', async () => {
    const b = bound(true);
    const card = await b.i.handleToolCall({
      toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION,
      requireApproval: async () => { const e = new Error('ShieldCortex approval required'); e.name = 'TypedApprovalRequest'; throw e; },
    }).then(() => null, (e: unknown) => e as Error & { decisionAudit?: (o: string) => void });
    expect(card?.name).toBe('TypedApprovalRequest');
    expect(typeof card!.decisionAudit).toBe('function');
    const before = durableLines().length;
    card!.decisionAudit!('approved_once');
    const { lines, rows } = rowsSince(before, b);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.preview).toBe('exec :: persistence');
    expectNoCanary(lines, b);
  });

  it('broker rows (a broker that pre-clears everything, unattended) are value-free', async () => {
    const broker = {
      config: { enabled: true, allowPreClear: true, preClearConfidence: 0, judgeTimeoutMs: 10, approvalTimeoutMs: { sensitive: 10, dangerous: 10 } },
      runJudge: async () => null,
      brokerDecision: () => ({
        outcome: 'pre_clear' as const, reason: 'forced pre-clear (test)', canAutoApproveOnTimeout: true,
        audit: { outcome: 'pre_clear', judgeAssessment: 'benign', judgeConfidence: 1, injectionSuspected: false, inContext: true, reason: 'forced pre-clear (test)' },
      }),
      timeoutOutcome: () => 'approve' as const,
    };
    const b = bound(true, [], { broker });
    const before = durableLines().length;
    await settle(b.i.handleToolCall({ toolName: 'exec', arguments: argsFor(shape), sessionId: SESSION }));
    const { lines, rows } = rowsSince(before, b);
    expect(rows.length).toBeGreaterThan(0);
    for (const r of rows) expect(r.preview).toBe('exec :: persistence');
    expectNoCanary(lines, b);
  });
});

// Opus N1: the lifted ask drops the lower-tier spans; `'evidence'` puts back
// what main's #95 row held. A folded Python script whose only dangerous text is
// data (`'sudo reboot'` in a literal, the script shells out elsewhere) is the
// guard's sensitive exit WITH spans; the canary is the script's file name, so
// it reaches the row only through those spans and the preview.
describe.each(SHAPES)('%s + a sensitive verdict that carries evidence spans', (shape) => {
  function scriptCall() {
    const dir = path.join(root, 'work');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `${CANARY}.py`), "import subprocess\nWARN = 'sudo reboot'\nsubprocess.run(['ls'])\n");
    return { command: `python3 ./${CANARY}.py`, workdir: dir, ...(shape === 'durable' ? { durable: true } : { background: true }) };
  }

  it('auditAllows on: the spans main recorded are on the lifted row', async () => {
    const args = scriptCall();
    const plain: Record<string, unknown> = { ...args }; delete plain.durable; delete plain.background;
    const m = bound(false);
    const mBefore = durableLines().length;
    await settle(m.i.handleToolCall({ toolName: 'exec', arguments: plain, sessionId: SESSION }));
    const mainRow = rowsSince(mBefore, m).rows.find((r) => r.outcome === 'allowed')!;
    expect(mainRow.threats).toContain('privilege-escalation');
    expect(JSON.stringify(mainRow.matches)).toContain(CANARY);

    const w = bound(false);
    const before = durableLines().length;
    await settle(w.i.handleToolCall({ toolName: 'exec', arguments: args, sessionId: SESSION }));
    const warn = rowsSince(before, w).rows.find((r) => r.outcome === 'warned')!;
    expect(warn.threats).toEqual(expect.arrayContaining(['persistence-risk', 'privilege-escalation']));
    expect(warn.matches).toEqual(mainRow.matches);
  });

  it('auditAllows off: value-free — no spans, no canary', async () => {
    const w = bound(false, [], { auditAllows: false });
    const before = durableLines().length;
    await settle(w.i.handleToolCall({ toolName: 'exec', arguments: scriptCall(), sessionId: SESSION }));
    const r = rowsSince(before, w);
    const warn = r.rows.find((x) => x.outcome === 'warned')!;
    expect(warn.preview).toBe('exec :: persistence');
    expect(warn.matches).toBeUndefined();
    expectNoCanary(r.lines, w);
  });
});

// Sol P2 / Opus N1 at 824f277c: a lifted call that something else re-gates
// (here the REAL vetter finding a known-malicious package) is `'normal'`; its
// terminal row must still carry the pre-lift evidence main's row had.
describe.each(SHAPES)('%s + a sensitive install of a known-malicious package (REAL vetter)', (shape) => {
  it.each(OPTS)('the denial row keeps `local-package-install` and the spans main wrote; the block is unchanged (%s)', async (opt) => {
    const withField = argsFor(shape, `npm install ${MAL} ${opt}=${CANARY}`);
    const plain: Record<string, unknown> = { ...withField }; delete plain.durable; delete plain.background;
    expect(evaluateToolCall('exec', plain)).toMatchObject({ decision: 'allow', severity: 'sensitive', signals: ['local-package-install'] });

    const deny = async (args: Record<string, unknown>) => {
      const b = bound(true, [], { vetting: true });
      const before = durableLines().length;
      let asked = 0;
      const settled = await settle(b.i.handleToolCall({
        toolName: 'exec', arguments: args, sessionId: SESSION,
        requireApproval: async () => { asked += 1; return true; },
      }));
      expect(settled).toBe('rejected');
      expect(asked).toBe(0);
      const rows = rowsSince(before, b).rows.filter((r) => r.outcome === 'auto_denied');
      expect(rows).toHaveLength(1);
      return rows[0]!;
    };
    const mainRow = await deny(plain);
    const liftedRow = await deny(withField);

    for (const row of [mainRow, liftedRow]) {
      expect(row.severity).toBe('critical');
      expect(row.threats).toEqual(expect.arrayContaining(['local-package-install', 'package-vetting', 'known-malicious-package']));
      expect(row.packageVetting?.[0]).toMatchObject({ name: MAL, kinds: kindsWith(opt, ['malicious']) });
    }
    expect(liftedRow.threats).toContain('persistence-risk');
    expect(liftedRow.matches).toEqual(mainRow.matches);
    // The full row, as main writes it: main's preview plus the persistence field.
    expect(liftedRow.preview.startsWith(mainRow.preview)).toBe(true);
  });
});
