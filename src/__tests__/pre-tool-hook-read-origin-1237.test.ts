/**
 * read-secret-file, Option B (PR #1237 r2, P1-f and P2-a), through the BUILT
 * Claude Code hook as a real subprocess.
 *
 * P1-f: a verdict the core marks `readOrigin` (a file-content read of a
 * recognised credential store) is released only by a human answer. No
 * `autoApprove` entry (any substring, any case, the empty string) and no
 * broker pre-clear releases it. Controls: the same entries still release a
 * shell `cat` of the same store and a Write/Edit `touch-sensitive-path` card
 * exactly as on main (those verdicts carry no marker), and an older dist whose
 * verdicts carry no marker behaves as main.
 *
 * P2-a / R3-3 / R4-2: a one-shot approval of a read-origin card binds the
 * exact call (no whitespace collapse) and the session directory, for every
 * path spelling. A marked card that cannot be bound that way gets no one-shot
 * at all (no spend, no pending record, no approve line); the prompt still asks.
 *
 * The broker is replaced through the SHIELDCORTEX_DIST_ROOT seam with one that
 * always pre-clears and never spawns a judge, so no model or network call is
 * made. Every path is fabricated.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK = join(repoRoot, 'scripts', 'pre-tool-hook.mjs');
const REAL_DIST = join(repoRoot, 'dist');
const REAL_IRON = join(REAL_DIST, 'defence', 'iron-dome');

type Call = { tool: string; input: Record<string, unknown> };
const READ_CARD: Call = { tool: 'Read', input: { file_path: '/home/u/.ssh/id_ed25519' } };
const MCP_READ_CARD: Call = { tool: 'mcp__fixturefs__read_text_file', input: { path: '/fixture/vault/demo.kdbx' } };
const SHELL_CAT: Call = { tool: 'Bash', input: { command: 'cat /home/u/.ssh/id_ed25519' } };
const WRITE_CARD: Call = { tool: 'Write', input: { file_path: '/fixture/app/.env', content: 'A=1' } };
const EDIT_CARD: Call = { tool: 'Edit', input: { file_path: '/home/u/.ssh/known_hosts', old_string: 'a', new_string: 'b' } };
// Older-dist compatibility calls: inert paths only.
const INERT_READ: Call = { tool: 'Read', input: { file_path: '/fixture/app/docs/notes.md' } };
const INERT_MCP_READ: Call = { tool: 'mcp__fixturefs__read_text_file', input: { path: '/fixture/app/docs/notes.md' } };

/** Broad entries, substrings of the read card's family/action/signal, and case variants. */
const ENTRIES: string[] = ['', 'read', 'READ', 'unknown', 'access', 'secret', 'path', 'sensitive', 'touch',
  'Touch-Sensitive-Path', 'access_secret_path'];

/** main's autoApprove matcher (hook and interceptor): substring over family, action, signals. */
function mainMatches(entry: string, v: { family: string; action: string; signals: string[] }): boolean {
  const hay = [v.family, v.action, ...v.signals].map(s => String(s).toLowerCase());
  const n = entry.toLowerCase();
  return hay.some(h => h === n || h.includes(n));
}

interface HookResult { decision?: string; reason?: string; stderr: string }

describe('PR #1237 P1-f / P2-a — read-origin cards through the built hook', () => {
  let home: string;
  let distRoot: string;
  let guard: { evaluateToolCall: (t: string, a: Record<string, unknown>) => { family: string; action: string; signals: string[]; decision: string; readOrigin?: true } };

  beforeAll(async () => {
    if (!existsSync(join(REAL_IRON, 'tool-action-guard.js'))) throw new Error('dist is missing: run npm run build:ts first');
    guard = await import(pathToFileURL(join(REAL_IRON, 'tool-action-guard.js')).href);
  });

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'sc-1237-hook-'));
    mkdirSync(join(home, '.shieldcortex'), { recursive: true });
    distRoot = mkdtempSync(join(tmpdir(), 'sc-1237-hook-dist-'));
    const shimIron = join(distRoot, 'defence', 'iron-dome');
    mkdirSync(shimIron, { recursive: true });
    const shimmed = new Set(['approval-broker.js', 'approval-judge.js']);
    for (const f of readdirSync(REAL_IRON)) {
      if (!f.endsWith('.js') || shimmed.has(f)) continue;
      writeFileSync(join(shimIron, f), `export * from ${JSON.stringify(pathToFileURL(join(REAL_IRON, f)).href)};\n`);
    }
    const realBroker = JSON.stringify(pathToFileURL(join(REAL_IRON, 'approval-broker.js')).href);
    const realJudge = JSON.stringify(pathToFileURL(join(REAL_IRON, 'approval-judge.js')).href);
    writeFileSync(join(shimIron, 'approval-broker.js'), [
      `import * as real from ${realBroker};`,
      `export * from ${realBroker};`,
      'export function brokerDecision(input) {',
      '  const d = real.brokerDecision(input);',
      "  return { ...d, outcome: 'pre_clear', reason: 'test shim: pre-clears everything', canAutoApproveOnTimeout: true, audit: { ...d.audit, outcome: 'pre_clear' } };",
      '}',
    ].join('\n'));
    writeFileSync(join(shimIron, 'approval-judge.js'), [
      `export * from ${realJudge};`,
      "const BENIGN = { assessment: 'benign', confidence: 0.99, inContext: true, injectionSuspected: false, rationale: 'test shim' };",
      'export async function runJudge() { return BENIGN; }',
      'export async function runJudgeDetailed() { return { result: BENIGN, timedOut: false, error: null }; }',
    ].join('\n'));
  });

  afterEach(() => {
    rmSync(home, { recursive: true, force: true });
    rmSync(distRoot, { recursive: true, force: true });
  });

  const shieldDir = () => join(home, '.shieldcortex');
  function writeConfig(g: Record<string, unknown>): void {
    writeFileSync(join(shieldDir(), 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true, ...g } }));
  }
  function approvedRows(): Array<Record<string, unknown>> {
    const dir = join(shieldDir(), 'audit');
    if (!existsSync(dir)) return [];
    return readdirSync(dir).filter(f => f.startsWith('realtime-'))
      .flatMap(f => readFileSync(join(dir, f), 'utf8').split('\n').filter(Boolean))
      .map(l => JSON.parse(l) as Record<string, unknown>)
      .filter(r => r.type === 'intercept' && r.outcome === 'approved');
  }
  function runHook(call: Call, opts: { cwd?: string; mode?: string } = {}): HookResult {
    const payload = JSON.stringify({
      session_id: 'sc-1237', cwd: opts.cwd ?? '/tmp', hook_event_name: 'PreToolUse',
      permission_mode: opts.mode ?? 'default', tool_name: call.tool, tool_input: call.input,
    });
    const env: Record<string, string | undefined> = { ...process.env };
    for (const key of Object.keys(env)) if (key.startsWith('SHIELDCORTEX_')) delete env[key];
    Object.assign(env, { HOME: home, USERPROFILE: home, SHIELDCORTEX_DIST_ROOT: distRoot, SHIELDCORTEX_CONFIG_DIR: shieldDir() });
    const run = spawnSync('node', [HOOK], { input: payload, env: env as NodeJS.ProcessEnv, timeout: 30_000, encoding: 'utf8' });
    const stdout = (run.stdout ?? '').trim();
    if (!stdout) return { stderr: run.stderr ?? '' };
    const out = JSON.parse(stdout).hookSpecificOutput ?? {};
    return { decision: out.permissionDecision, reason: out.permissionDecisionReason, stderr: run.stderr ?? '' };
  }

  it('premise: the read cards carry the marker; the shell, Write and Edit cards do not', () => {
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      const v = guard.evaluateToolCall(c.tool, c.input);
      expect({ c, d: v.decision, s: v.signals, m: v.readOrigin }).toEqual({ c, d: 'require_approval', s: ['touch-sensitive-path'], m: true });
    }
    for (const c of [SHELL_CAT, WRITE_CARD, EDIT_CARD]) {
      const v = guard.evaluateToolCall(c.tool, c.input);
      expect({ c, d: v.decision, s: v.signals, m: v.readOrigin }).toEqual({ c, d: 'require_approval', s: ['touch-sensitive-path'], m: undefined });
    }
  });

  it('no autoApprove entry releases a built-in Read or a non-built-in MCP read store card', () => {
    for (const entry of ENTRIES) {
      writeConfig({ autoApprove: [entry] });
      for (const c of [READ_CARD, MCP_READ_CARD]) {
        expect({ entry, tool: c.tool, d: runHook(c).decision }).toEqual({ entry, tool: c.tool, d: 'ask' });
      }
    }
    expect(approvedRows()).toEqual([]);
  }, 180_000);

  it('control: the same entries release the shell cat and the Write/Edit cards exactly as on main', () => {
    for (const entry of ENTRIES) {
      writeConfig({ autoApprove: [entry] });
      for (const c of [SHELL_CAT, WRITE_CARD, EDIT_CARD]) {
        const want = mainMatches(entry, guard.evaluateToolCall(c.tool, c.input)) ? undefined : 'ask';
        expect({ entry, tool: c.tool, d: runHook(c).decision }).toEqual({ entry, tool: c.tool, d: want });
      }
    }
    // '' matches every verdict on main, so at least those three released.
    expect(approvedRows().length).toBeGreaterThanOrEqual(3);
  }, 240_000);

  it('a broker that pre-clears leaves both read cards to the prompt; it still pre-clears the shell cat', () => {
    writeConfig({ broker: { enabled: true } });
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      const r = runHook(c);
      expect({ tool: c.tool, d: r.decision }).toEqual({ tool: c.tool, d: 'ask' });
      expect(r.stderr).not.toMatch(/PRE-CLEARED/);
    }
    const shell = runHook(SHELL_CAT);
    expect(shell.decision).toBeUndefined();
    expect(shell.stderr).toMatch(/PRE-CLEARED/);
  }, 60_000);

  it('an older dist (no marker, no predicate export) releases its unmarked read card as main releases any card', () => {
    // The shim returns a synthetic card of the read card's shape with NO
    // `readOrigin` field, built from the inert call's own verdict; no store
    // path is evaluated.
    const realGuard = JSON.stringify(pathToFileURL(join(REAL_IRON, 'tool-action-guard.js')).href);
    writeFileSync(join(distRoot, 'defence', 'iron-dome', 'tool-action-guard.js'), [
      `import * as real from ${realGuard};`,
      `export * from ${realGuard};`,
      'export const isReadOriginCredentialVerdict = undefined;',
      'export function evaluateToolCall(t, ...a) {',
      '  return { ...real.evaluateToolCall(t, ...a), decision: "require_approval", severity: "dangerous",',
      '    family: t === "Read" ? "read" : "unknown", action: "access_secret_path", signals: ["touch-sensitive-path"],',
      '    reason: "test shim: an unmarked read card from an older dist" };',
      '}',
    ].join('\n'));
    writeConfig({ autoApprove: ['touch'] });
    expect(runHook(INERT_READ).decision).toBeUndefined();
    expect(runHook(INERT_MCP_READ).decision).toBeUndefined();
    expect(approvedRows()).toHaveLength(2);
  }, 60_000);

  it('P2-a: a one-shot approval of a read card is spent once, by the exact call in the same cwd only', async () => {
    writeConfig({});
    const exact: Call = { tool: 'mcp__fixturefs__read_text_file', input: { path: 'config/.env' } };
    const refused = runHook(exact, { cwd: '/fixture/app' });
    expect(refused.decision).toBe('ask');
    const hash = refused.reason!.match(/shieldcortex approve ([0-9a-f]{12})/)![1];
    const { approveRequest } = await import(pathToFileURL(join(REAL_IRON, 'action-approvals.js')).href);
    expect(approveRequest(hash, { home }).ok).toBe(true);

    // None of these spends it.
    const variants: Array<[string, Call, string]> = [
      ['whitespace variant', { tool: exact.tool, input: { path: ' config/.env' } }, '/fixture/app'],
      ['different raw tool', { tool: 'mcp__otherfs__read_text_file', input: { path: 'config/.env' } }, '/fixture/app'],
      ['different cwd', exact, '/fixture/other'],
      ['changed input', { tool: exact.tool, input: { path: 'config/.env.local' } }, '/fixture/app'],
    ];
    for (const [label, call, cwd] of variants) {
      expect({ label, d: runHook(call, { cwd }).decision }).toEqual({ label, d: 'ask' });
    }
    // The exact retry spends it once.
    const spent = runHook(exact, { cwd: '/fixture/app' });
    expect(spent.decision).toBeUndefined();
    expect(spent.stderr).toMatch(/consumed operator approval/);
    expect(runHook(exact, { cwd: '/fixture/app' }).decision).toBe('ask');
  }, 90_000);

  // r3, R3-3(a): a marked card that cannot be bound exactly is never given a
  // one-shot: no spend (not even of an approved tolerant grant for the same
  // call), no pending record, no approve line. The prompt still asks.
  async function realApprovals() {
    return import(pathToFileURL(join(REAL_IRON, 'action-approvals.js')).href);
  }
  function shimApprovals(lines: string[]): void {
    const real = JSON.stringify(pathToFileURL(join(REAL_IRON, 'action-approvals.js')).href);
    writeFileSync(join(distRoot, 'defence', 'iron-dome', 'action-approvals.js'), [`export * from ${real};`, ...lines].join('\n'));
  }
  async function approvedTolerantGrant(call: Call): Promise<string> {
    const { recordPending, approveRequest } = await realApprovals();
    const rec = recordPending({ tool: call.tool, input: call.input, summary: 's', signals: [] }, { home });
    expect(approveRequest(rec.hash.slice(0, 12), { home }).ok).toBe(true);
    return rec.hash;
  }

  it.each([
    ['the helper is missing', ['export const readApprovalHash = undefined;']],
    ['the helper throws', ['export function readApprovalHash() { throw new Error("test shim"); }']],
    ['the helper returns a malformed hash', ['export function readApprovalHash() { return "not-a-hash"; }']],
  ] as Array<[string, string[]]>)('R3-3a: %s: asks, mints nothing, spends no tolerant grant', async (_label, lines) => {
    writeConfig({});
    const tolerant = await approvedTolerantGrant(MCP_READ_CARD);
    shimApprovals(lines);
    const r = runHook(MCP_READ_CARD, { cwd: '/fixture/app' });
    expect(r.decision).toBe('ask');
    expect(r.reason).not.toMatch(/shieldcortex approve/);
    expect(r.stderr).not.toMatch(/consumed operator approval/);
    const { listApprovals } = await realApprovals();
    const rows = listApprovals({ home }) as Array<{ hash: string; approvedAt?: number }>;
    expect(rows.map(x => ({ hash: x.hash, approved: !!x.approvedAt }))).toEqual([{ hash: tolerant, approved: true }]);
  }, 60_000);

  it.each([
    ['a relative path', { path: 'config/.env' }],
    ['an absolute path (r4, R4-2)', { path: '/fixture/vault/demo.kdbx' }],
  ] as Array<[string, Record<string, unknown>]>)('R3-3a/c, R4-2: %s with no cwd from the host asks and mints nothing', async (_label, input) => {
    writeConfig({});
    const call: Call = { tool: 'mcp__fixturefs__read_text_file', input };
    const r = runHook(call, { cwd: '' });
    expect(r.decision).toBe('ask');
    expect(r.reason).not.toMatch(/shieldcortex approve/);
    const { listApprovals } = await realApprovals();
    expect(listApprovals({ home })).toEqual([]);
  }, 60_000);

  it.each([
    ['a home variable', { path: '$HOME/.netrc' }],
    ['a drive-relative path', { path: 'C:fixture\\.env' }],
    ['a file: URI with no absolute path', { uri: 'file:.env' }],
    // r4 (R4-2): no spelling is free of the cwd.
    ['a POSIX absolute path (r4, R4-2)', { path: '/fixture/vault/demo.kdbx' }],
    ['a forward-slash drive path (r4, R4-2)', { path: 'C:/fixture/vault/demo.kdbx' }],
    ['a /proc/self/cwd path (r4, R4-2)', { path: '/proc/self/cwd/vault/demo.kdbx' }],
  ] as Array<[string, Record<string, unknown>]>)('R3-3c, R4-2: %s is bound to the session cwd', async (_label, input) => {
    writeConfig({});
    const call: Call = { tool: 'mcp__fixturefs__read_text_file', input };
    const refused = runHook(call, { cwd: '/fixture/a' });
    expect(refused.decision).toBe('ask');
    const hash = refused.reason!.match(/shieldcortex approve ([0-9a-f]{12})/)![1];
    const { approveRequest } = await realApprovals();
    expect(approveRequest(hash, { home }).ok).toBe(true);
    expect(runHook(call, { cwd: '/fixture/b' }).decision).toBe('ask');
    const spent = runHook(call, { cwd: '/fixture/a' });
    expect(spent.decision).toBeUndefined();
    expect(spent.stderr).toMatch(/consumed operator approval/);
  }, 90_000);

  it('P2-a control: a shell card binds the exact text, not the session directory (a whitespace variant does not spend it)', async () => {
    writeConfig({});
    const refused = runHook(SHELL_CAT);
    const hash = refused.reason!.match(/shieldcortex approve ([0-9a-f]{12})/)![1];
    const { approveRequest } = await import(pathToFileURL(join(REAL_IRON, 'action-approvals.js')).href);
    expect(approveRequest(hash, { home }).ok).toBe(true);
    expect(runHook({ tool: 'Bash', input: { command: 'cat  /home/u/.ssh/id_ed25519' } }).decision).toBe('ask');
    const spent = runHook(SHELL_CAT, { cwd: '/fixture/other' });
    expect(spent.decision).toBeUndefined();
    expect(spent.stderr).toMatch(/consumed operator approval/);
    expect(runHook(SHELL_CAT).decision).toBe('ask');
  }, 90_000);
});
