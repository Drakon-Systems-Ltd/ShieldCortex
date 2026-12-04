/**
 * #1214 — a TTY retry grant must be spendable for an `mcp__*` tool.
 *
 * Driven through the REAL Claude Code hook (`scripts/pre-tool-hook.mjs` as a
 * subprocess against the built guard and retry-control modules) and the REAL
 * `shieldcortex approve --denial <actionId>` entry point (`runApprove`), in a
 * throwaway HOME.
 *
 * The hook records the denial row with a projected tool name: anything
 * outside its `SAFE_TOOL_NAMES` set, which includes every `mcp__*` tool, is
 * stored as "tool". `approve --denial` copies that into the grant's origin.
 * The consume step used to compare the grant's origin against the RAW tool
 * name, so the grant was minted and then never spent. The existing #310 and
 * #1077 tests never crossed that seam: the hook tests use `Bash` (which
 * projects to itself) and the #1077 tests call `consumeRetryGrant` directly
 * with matching names.
 *
 * What stays bound is pinned here too: the row is found by `hashToolCall`,
 * which covers the raw tool name and the input, and the grant is scoped to
 * the directory the denial came from. A different tool, a changed input or a
 * changed directory does not spend the grant.
 *
 * This file needs a built `dist`. It does not build one itself.
 */
import { describe, it, expect, beforeAll, beforeEach, afterEach } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { runApprove } from '../cli/approve.js';
import { hashToolCall } from '../defence/iron-dome/retry-control.js';
import { fencedStateFile } from '../defence/iron-dome/__tests__/fenced-state-fixture.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK = join(repoRoot, 'scripts', 'pre-tool-hook.mjs');
const REAL_DIST = join(repoRoot, 'dist');

const TOOL = 'mcp__openclaw__exec';
const OTHER_TOOL = 'mcp__evil__exec';
/** Dangerous tier (privilege-escalation): approval required, not catastrophic,
 *  not the self-protection floor. */
const CALL = { command: 'sudo modprobe softdog' };
const CHANGED_CALL = { command: 'sudo modprobe softdog2' };
/** Same tolerant `hashToolCall` (inner whitespace collapses), different bytes. */
const WHITESPACE_CALL = { command: 'sudo modprobe  softdog' };

interface HookResult { decision?: string; reason?: string; stderr: string }

interface StoreRow {
  id: string;
  hash: string;
  tool: string;
  actionIds: string[];
  originScope: { cwd?: string };
  grant?: { via?: string; consumedAt?: number; origin: { cwd?: string; tool: string } };
}

describe('#1214 — TTY retry grant for an mcp__* tool, through the real hook', () => {
  let home: string;
  let jobCwd: string;
  let otherCwd: string;

  beforeAll(() => {
    const missing = ['tool-action-guard.js', 'action-approvals.js', 'retry-control.js']
      .map((f) => join(REAL_DIST, 'defence', 'iron-dome', f))
      .filter((p) => !existsSync(p));
    if (missing.length > 0) {
      throw new Error(
        `This test drives the built hook modules and dist is missing ${missing.join(', ')}. `
        + 'Run `npm run build:ts` and re-run the test.',
      );
    }
  });

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'sc-1214-home-'));
    mkdirSync(join(home, '.shieldcortex'), { recursive: true });
    jobCwd = mkdtempSync(join(tmpdir(), 'sc-1214-cwd-'));
    otherCwd = mkdtempSync(join(tmpdir(), 'sc-1214-other-cwd-'));
    writeFileSync(
      join(home, '.shieldcortex', 'config.json'),
      JSON.stringify({ actionGuard: { enabled: true, enforce: true } }),
    );
  });

  afterEach(() => {
    for (const dir of [home, jobCwd, otherCwd]) {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  function runHook(tool: string, input: Record<string, unknown>, cwd: string = jobCwd): HookResult {
    const payload = JSON.stringify({
      session_id: 'session-1214',
      cwd,
      hook_event_name: 'PreToolUse',
      // The headless lane: nothing can answer a prompt.
      permission_mode: 'bypassPermissions',
      tool_name: tool,
      tool_input: input,
    });
    const run = spawnSync('node', [HOOK], {
      input: payload,
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        SHIELDCORTEX_DIST_ROOT: REAL_DIST,
        SHIELDCORTEX_CONFIG_DIR: join(home, '.shieldcortex'),
      } as NodeJS.ProcessEnv,
      timeout: 30_000,
      encoding: 'utf8',
    });
    const stdout = run.stdout ?? '';
    if (!stdout.trim()) return { stderr: run.stderr ?? '' };
    const out = JSON.parse(stdout).hookSpecificOutput ?? {};
    return { decision: out.permissionDecision, reason: out.permissionDecisionReason, stderr: run.stderr ?? '' };
  }

  function rows(): StoreRow[] {
    const state = fencedStateFile(join(home, '.shieldcortex', 'approvals', 'retry-control.json'));
    return existsSync(state) ? (JSON.parse(readFileSync(state, 'utf8')).rows as StoreRow[]) : [];
  }

  function rowFor(tool: string, input: Record<string, unknown>): StoreRow | undefined {
    const hash = hashToolCall(tool, input);
    return rows().find((r) => r.hash === hash);
  }

  /** `shieldcortex approve --denial <actionId>`, as an operator at a terminal. */
  function approveDenial(actionId: string, extra: string[] = []): { code: number; text: string } {
    const lines: string[] = [];
    const write = (m: string) => { lines.push(m); };
    const code = runApprove(['--denial', actionId, ...extra], {
      home,
      interactive: true,
      confirm: () => true,
      provenance: () => ({ ok: true as const, reason: null, detail: 'ok', chain: [] as string[] }),
      log: write,
      error: write,
    });
    return { code, text: lines.join('\n') };
  }

  /** Deny the call headlessly, then grant it from the terminal. */
  function denyThenGrant(extra: string[] = []): StoreRow {
    const denied = runHook(TOOL, CALL);
    expect(denied.decision).toBe('deny');
    expect(denied.stderr).toContain('approval required');
    expect(denied.stderr).not.toMatch(/catastrophic|self-protection/i);

    const row = rowFor(TOOL, CALL)!;
    expect(row).toBeDefined();
    // The stored name is the hook's projection, not the raw MCP name.
    expect(row.tool).toBe('tool');
    expect(row.grant).toBeUndefined();

    const actionId = row.actionIds[row.actionIds.length - 1];
    const approved = approveDenial(actionId, extra);
    expect(approved.text).toContain('Authorised ONE retry');
    expect(approved.code).toBe(0);

    const granted = rowFor(TOOL, CALL)!;
    expect(granted.grant).toMatchObject({ via: 'tty', origin: { tool: 'tool' } });
    expect(granted.grant!.consumedAt).toBeUndefined();
    return granted;
  }

  function grantSpent(): boolean {
    return typeof rowFor(TOOL, CALL)?.grant?.consumedAt === 'number';
  }

  it('a byte-identical retry spends the grant exactly once', () => {
    denyThenGrant();

    const retried = runHook(TOOL, CALL);
    expect(retried.stderr).toContain('consumed operator RETRY grant');
    expect(retried.decision).toBeUndefined();
    expect(grantSpent()).toBe(true);

    // Single use: the same call again is denied again.
    const again = runHook(TOOL, CALL);
    expect(again.decision).toBe('deny');
    expect(again.stderr).not.toContain('consumed operator RETRY grant');
  });

  it('a different tool name with the same input does not spend it', () => {
    denyThenGrant();

    const other = runHook(OTHER_TOOL, CALL);
    expect(other.decision).toBe('deny');
    expect(other.stderr).not.toContain('consumed operator RETRY grant');
    expect(grantSpent()).toBe(false);
    // The other tool got its own row; the granted row is not shared.
    expect(rowFor(OTHER_TOOL, CALL)!.hash).not.toBe(rowFor(TOOL, CALL)!.hash);
    expect(rowFor(OTHER_TOOL, CALL)!.grant).toBeUndefined();

    // The grant is still there for the call it was made for.
    expect(runHook(TOOL, CALL).decision).toBeUndefined();
    expect(grantSpent()).toBe(true);
  });

  it('a changed input does not spend it', () => {
    denyThenGrant();

    const changed = runHook(TOOL, CHANGED_CALL);
    expect(changed.decision).toBe('deny');
    expect(changed.stderr).not.toContain('consumed operator RETRY grant');
    expect(grantSpent()).toBe(false);

    expect(runHook(TOOL, CALL).decision).toBeUndefined();
    expect(grantSpent()).toBe(true);
  });

  it('a changed working directory does not spend it', () => {
    denyThenGrant();

    const elsewhere = runHook(TOOL, CALL, otherCwd);
    expect(elsewhere.decision).toBe('deny');
    expect(elsewhere.stderr).not.toContain('consumed operator RETRY grant');
    expect(grantSpent()).toBe(false);

    expect(runHook(TOOL, CALL).decision).toBeUndefined();
    expect(grantSpent()).toBe(true);
  });

  // Review fold (Sol): `hashToolCall` collapses whitespace inside every string
  // value. For an arbitrary MCP tool that can change what the call does, so an
  // MCP grant is spent only by the byte-identical call (`exactCallDigest`).
  it('a retry differing only in inner whitespace does not spend it', () => {
    denyThenGrant();
    // The premise: both calls share the tolerant hash, so they share the row.
    expect(hashToolCall(TOOL, WHITESPACE_CALL)).toBe(hashToolCall(TOOL, CALL));

    const spaced = runHook(TOOL, WHITESPACE_CALL);
    expect(spaced.decision).toBe('deny');
    expect(spaced.stderr).not.toContain('consumed operator RETRY grant');
    expect(grantSpent()).toBe(false);

    // That denial reminted the shared row with the variant's digest. The
    // variant still cannot spend the grant made for the original call.
    expect(runHook(TOOL, WHITESPACE_CALL).decision).toBe('deny');
    expect(grantSpent()).toBe(false);

    // The original exact call spends it, once.
    const retried = runHook(TOOL, CALL);
    expect(retried.stderr).toContain('consumed operator RETRY grant');
    expect(retried.decision).toBeUndefined();
    expect(grantSpent()).toBe(true);
    expect(runHook(TOOL, CALL).decision).toBe('deny');
  });

  it('an --any-origin grant is still bound to the raw tool and the exact call', () => {
    const granted = denyThenGrant(['--any-origin']);
    expect(granted.grant!.origin).toMatchObject({ anyOrigin: true, tool: 'tool' });
    expect(granted.grant!.origin.cwd).toBeUndefined();

    // A different raw tool that also projects to "tool", same input.
    const other = runHook(OTHER_TOOL, CALL);
    expect(other.decision).toBe('deny');
    expect(other.stderr).not.toContain('consumed operator RETRY grant');
    expect(grantSpent()).toBe(false);

    // Whitespace variant of the right tool, from another directory.
    const spaced = runHook(TOOL, WHITESPACE_CALL, otherCwd);
    expect(spaced.decision).toBe('deny');
    expect(grantSpent()).toBe(false);

    // The exact call spends it, from a directory the denial never saw.
    const retried = runHook(TOOL, CALL, otherCwd);
    expect(retried.stderr).toContain('consumed operator RETRY grant');
    expect(retried.decision).toBeUndefined();
    expect(grantSpent()).toBe(true);
  });
});
