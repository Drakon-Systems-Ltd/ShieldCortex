/**
 * #1259 (Sol round-2 blocker A on #1260) — a call that is gated ONLY because
 * the OpenClaw exec persistence gate raised it writes no argument value to the
 * local audit.
 *
 * Before the gate, a benign exec (`ls …`) was an unaudited allow, or at most
 * the name-only drift/native-exec row (#1025/#1031). The gate puts the same
 * call on the gated path, where the row normally carries a
 * `summariseToolArgs` preview and an #224 `actionKey` built from the command's
 * tokens (dash-prefixed ones kept verbatim). This suite drives the REAL guard,
 * the REAL interceptor and the REAL binding (`attachEnforcementBinding`, the
 * plugin's own `bindAudit` shape) and reads every row as written to the local
 * audit file, the cloud sink and the session-guard index.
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
  isPersistenceLiftOnly,
  PERSISTENCE_LIFT_SIGNALS,
  type InterceptAuditEntry,
} from '../interceptor.js';
import {
  evaluateToolCall,
  OPENCLAW_EXEC_PERSISTENCE_LIFT_SIGNALS,
} from '../../../src/defence/iron-dome/tool-action-guard.js';
import { setNativeHostVersion } from '../../../src/defence/iron-dome/tool-input-schema.js';
import { attachEnforcementBinding } from '../../../src/defence/iron-dome/enforcement-binding.js';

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

function bound(enforce: boolean, autoApprove: string[] = []) {
  const sink: InterceptAuditEntry[] = [];
  const indexed: InterceptAuditEntry[] = [];
  const i = createInterceptor(
    {
      ...DEFAULT_CONFIG,
      actionGuard: { enabled: true, enforce, autoApprove },
      logger: { info: () => {}, warn: () => {} },
    } as never,
    okPipeline as never,
    {
      evaluateToolCall: evaluateToolCall as never,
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
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous', persistenceLift: true });
    expect(isPersistenceLiftOnly(v)).toBe(true);
  });

  it('the interceptor holds the same lift-signal set the guard exports', () => {
    expect([...PERSISTENCE_LIFT_SIGNALS].sort()).toEqual([...OPENCLAW_EXEC_PERSISTENCE_LIFT_SIGNALS].sort());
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
    expect(isPersistenceLiftOnly(v)).toBe(false);
    const b = bound(false);
    const before = durableLines().length;
    expect(await settle(b.i.handleToolCall({ toolName: 'exec', arguments: args, sessionId: SESSION }))).toBe('resolved');
    const { rows } = rowsSince(before, b);
    const warn = rows.find((r) => r.outcome === 'warned');
    expect(warn).toBeDefined();
    expect(warn!.preview).toContain(CANARY);
  });

  it('isPersistenceLiftOnly is false once a signal outside the lift set rides on the verdict', () => {
    expect(isPersistenceLiftOnly({ persistenceLift: true, signals: ['persistence-risk'] })).toBe(true);
    expect(isPersistenceLiftOnly({ persistenceLift: true, signals: ['persistence-risk', 'package-advisory'] })).toBe(false);
    expect(isPersistenceLiftOnly({ signals: ['persistence-risk'] })).toBe(false);
  });
});
