/**
 * An approval belongs to the exact text that was approved.
 *
 * The sample commands in this file are never run. The PreToolUse guard hook is
 * spawned as a subprocess, reads them as text and answers. Every test has its
 * own throwaway home, deleted afterwards.
 *
 * The hook reads the built modules: run `npm run build:ts` first.
 */

import { describe, it, expect, jest, beforeAll, beforeEach, afterEach } from '@jest/globals';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

import { runApprove } from '../cli/approve.js';
import * as approvals from '../defence/iron-dome/action-approvals.js';
import * as retry from '../defence/iron-dome/retry-control.js';
import { ToolsetGuard, type ToolsetApprovalCard, type ToolsetConfirmContext } from '../integrations/claude-toolsets.js';

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const HOOK = join(repoRoot, 'scripts', 'pre-tool-hook.mjs');

/** Needs admin rights, so the guard asks. Only ever read as text. */
const HELD = 'sudo modprobe softdog';

/** [what differs, the approved text, the other text] */
const PAIRS: Array<[string, string, string]> = [
  ['a line break instead of a blank', `${HELD}; echo one two`, `${HELD}; echo one\ntwo`],
  ['blanks inside quotes', `${HELD}; echo "one two"`, `${HELD}; echo "one  two"`],
  ['a line break behind a #', `${HELD} # note echo one`, `${HELD} # note\necho one`],
  ['a blank at the end', HELD, `${HELD} `],
  ['a line break at the end', HELD, `${HELD}\n`],
  ['a blank at the start', HELD, ` ${HELD}`],
  ['two blanks instead of one, outside quotes', `${HELD}; echo one`, `${HELD};  echo one`],
  ['a tab instead of a blank', `${HELD}; echo one`, `${HELD};\techo one`],
];

let home: string;

beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'sc-approval-text-'));
});

afterEach(() => {
  rmSync(home, { recursive: true, force: true });
});

/** Run the hook against one Bash call and return whatever it answered. */
function runHook(input: Record<string, unknown>): { decision?: string; reason?: string } {
  const payload = JSON.stringify({
    session_id: 'approval-text',
    cwd: '/tmp',
    hook_event_name: 'PreToolUse',
    tool_name: 'Bash',
    tool_input: input,
    permission_mode: 'default',
  });
  const env: Record<string, string | undefined> = { ...process.env, HOME: home, USERPROFILE: home };
  for (const key of Object.keys(env)) {
    if (key.startsWith('SHIELDCORTEX_')) delete env[key];
  }
  const stdout = execFileSync('node', [HOOK], {
    input: payload, env, timeout: 30_000, stdio: ['pipe', 'pipe', 'pipe'],
  }).toString();
  if (!stdout.trim()) return {};
  const out = JSON.parse(stdout).hookSpecificOutput ?? {};
  return { decision: out.permissionDecision, reason: out.permissionDecisionReason };
}

/** The short hash the hook prints for the person who answers. */
function printedHash(reason: string | undefined): string {
  const m = /shieldcortex approve ([0-9a-f]{12})/.exec(reason ?? '');
  expect(m).not.toBeNull();
  return m![1];
}

describe('an approval through the guard hook', () => {
  beforeAll(() => {
    const built = ['tool-action-guard.js', 'action-approvals.js', 'retry-control.js']
      .map((f) => join(repoRoot, 'dist', 'defence', 'iron-dome', f));
    if (!built.every((p) => existsSync(p))) throw new Error('dist is missing: run npm run build:ts first');
  });

  beforeEach(() => {
    mkdirSync(join(home, '.shieldcortex'), { recursive: true });
    writeFileSync(
      join(home, '.shieldcortex', 'config.json'),
      JSON.stringify({ actionGuard: { enabled: true, enforce: true } }),
    );
  });

  it.each(PAIRS)('is spent by the approved text only: %s', (_what, one, two) => {
    const refused = runHook({ command: one });
    expect(refused.decision).toBe('ask');
    expect(approvals.approveRequest(printedHash(refused.reason), { home }).ok).toBe(true);

    expect(runHook({ command: two }).decision).toBe('ask');
    expect(runHook({ command: one }).decision).toBeUndefined();
    expect(runHook({ command: one }).decision).toBe('ask');
  }, 120_000);

  it('still fits the same command with another description and another timeout', () => {
    const refused = runHook({ command: HELD, description: 'first label', timeout: 1000 });
    expect(refused.decision).toBe('ask');
    expect(approvals.approveRequest(printedHash(refused.reason), { home }).ok).toBe(true);
    expect(runHook({ command: HELD, description: 'second label', timeout: 2000 }).decision).toBeUndefined();
  }, 60_000);

  it('the hash in the message is the one the request is filed under', () => {
    const [, one, two] = PAIRS[1];
    const first = printedHash(runHook({ command: one }).reason);
    expect(approvals.listApprovals({ home }).map((r) => approvals.shortHash(r.hash))).toEqual([first]);
    const second = printedHash(runHook({ command: two }).reason);
    expect(second).not.toBe(first);
    expect(approvals.listApprovals({ home }).map((r) => approvals.shortHash(r.hash)).sort())
      .toEqual([first, second].sort());
  }, 60_000);

  it('a record filed under hashToolCall is not spent and the call is asked again', () => {
    const input = { command: HELD };
    const hash = approvals.hashToolCall('Bash', input);
    approvals.recordPending({ tool: 'Bash', input, summary: HELD, signals: [], hash }, { home });
    expect(approvals.approveRequest(hash, { home }).ok).toBe(true);

    const again = runHook(input);
    expect(again.decision).toBe('ask');
    expect(printedHash(again.reason)).not.toBe(approvals.shortHash(hash));
    const kept = approvals.listApprovals({ home }).find((r) => r.hash === hash);
    expect(kept?.approvedAt).toBeDefined();
    expect(kept?.consumedAt).toBeUndefined();
  }, 60_000);
});

describe('approvalHash', () => {
  function approvalHash(tool: string, input: unknown): string {
    const fn = (approvals as unknown as Record<string, unknown>).approvalHash;
    expect(typeof fn).toBe('function');
    return (fn as (t: string, i: unknown) => string)(tool, input);
  }

  it.each(PAIRS)('differs for %s', (_what, one, two) => {
    expect(approvalHash('Bash', { command: one })).not.toBe(approvalHash('Bash', { command: two }));
  });

  it('is 64 lowercase hex and equals neither hashToolCall nor exactCallDigest', () => {
    const hash = approvalHash('Bash', { command: 'echo one' });
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    expect(hash).not.toBe(approvals.hashToolCall('Bash', { command: 'echo one' }));
    expect(hash).not.toBe(approvals.exactCallDigest('Bash', { command: 'echo one' }));
  });

  it('leaves out the label fields of the reviewed tools, the timeout of Bash, and nothing else', () => {
    const bash = approvalHash('Bash', { command: 'echo one' });
    expect(approvalHash('Bash', { command: 'echo one', description: 'label', timeout: 5 })).toBe(bash);
    expect(approvalHash('Bash', { command: 'echo one', run_in_background: true })).not.toBe(bash);
    const exec = approvalHash('exec', { command: 'echo one' });
    expect(approvalHash('exec', { command: 'echo one', title: 'label' })).toBe(exec);
    expect(approvalHash('exec', { command: 'echo one', timeout: 5 })).not.toBe(exec);
    expect(approvalHash('mcp__other__tool', { text: 'one', description: 'a' }))
      .not.toBe(approvalHash('mcp__other__tool', { text: 'one', description: 'b' }));
  });

  it('does not depend on key order', () => {
    expect(approvalHash('Bash', { command: 'echo one', cwd: '/tmp' }))
      .toBe(approvalHash('Bash', { cwd: '/tmp', command: 'echo one' }));
  });
});

describe('a denial', () => {
  const ONE = { command: 'echo one two' };
  const TWO = { command: 'echo one\ntwo' };
  const THREE = { command: 'echo  one\ttwo ' };

  function pend(input: unknown, tool = 'Bash', hash?: string): string {
    return approvals.recordPending(
      { tool, input, summary: 'sample', signals: [], ...(hash ? { hash } : {}) }, { home },
    ).hash;
  }
  const onFile = (): string[] => approvals.listApprovals({ home }).map((r) => r.hash).sort();

  it('leaves no pending request for the same call in other whitespace', () => {
    const one = pend(ONE);
    const two = pend(TWO);
    const three = pend(THREE);
    expect(new Set([one, two, three]).size).toBe(3);

    const denied = approvals.denyRequest(two, { home });
    expect(denied.ok).toBe(true);
    if (denied.ok) expect(denied.record.hash).toBe(two);
    expect(onFile()).toEqual([]);
    for (const hash of [one, two, three]) {
      expect(approvals.approveRequest(hash, { home })).toEqual({ ok: false, reason: 'not-found' });
    }
  });

  it('leaves a request that is already approved as it is', () => {
    const one = pend(ONE);
    const two = pend(TWO);
    expect(approvals.approveRequest(one, { home }).ok).toBe(true);
    expect(approvals.denyRequest(two, { home }).ok).toBe(true);
    expect(onFile()).toEqual([one]);
    expect(approvals.consumeApproval('Bash', TWO, { home })).toBeNull();
    expect(approvals.consumeApproval('Bash', ONE, { home })?.hash).toBe(one);
  });

  it('leaves another command, another tool and a caller-bound request on file', () => {
    const one = pend(ONE);
    const otherCommand = pend({ command: 'echo three' });
    const otherTool = pend(ONE, 'exec');
    const readHash = approvals.readApprovalHash('Bash', ONE, '/tmp')!;
    pend(ONE, 'Bash', readHash);
    expect(approvals.denyRequest(one, { home }).ok).toBe(true);
    expect(onFile()).toEqual([otherCommand, otherTool, readHash].sort());
  });

  it('denying a caller-bound request removes that request only', () => {
    const one = pend(ONE);
    const readHash = approvals.readApprovalHash('Bash', ONE, '/tmp')!;
    const otherRead = approvals.readApprovalHash('Bash', TWO, '/tmp')!;
    pend(ONE, 'Bash', readHash);
    pend(TWO, 'Bash', otherRead);
    expect(approvals.denyRequest(readHash, { home }).ok).toBe(true);
    expect(onFile()).toEqual([one, otherRead].sort());
  });
});

describe('the toolset integration', () => {
  it('an approval for one input does not run an input that differs only in whitespace', async () => {
    const guard = new ToolsetGuard({ toolset: 'computer', mode: 'enforce', approvalsHome: home });
    const cards: ToolsetApprovalCard[] = [];
    const confirm = guard.confirm(async (_c, card) => { cards.push(card); return cards.length !== 2; });
    const ctx = (id: string, text: string): ToolsetConfirmContext => ({ member: 'type', input: { text }, toolUse: { id } });
    const ran: string[] = [];
    const run = (id: string, text: string) =>
      guard.execute({ toolUse: { id } }, 'type', { text }, async () => { ran.push(text); });

    // The approved request is the one on file, and only its input runs.
    expect(await confirm(ctx('t1', 'one two\n'))).toBe(true);
    expect(approvals.listApprovals({ home }).filter((r) => r.approvedAt).map((r) => r.hash)).toEqual([cards[0].approvalKey]);
    expect(await confirm(ctx('t2', 'one  two\n'))).toBe(false);
    expect(cards[1].approvalKey).not.toBe(cards[0].approvalKey);
    await expect(run('t2', 'one  two\n')).rejects.toThrow(/blocked/);
    await run('t1', 'one two\n');
    expect(ran).toEqual(['one two\n']);

    // An input that changes after the approval does not run either.
    expect(await confirm(ctx('t3', 'one two\n'))).toBe(true);
    await expect(run('t3', 'one\ttwo\n')).rejects.toThrow(/blocked/);
    expect(ran).toEqual(['one two\n']);
  });

  it('a call runs on its own approval, not on the approval of another call', async () => {
    const guard = new ToolsetGuard({ toolset: 'computer', mode: 'enforce', approvalsHome: home });
    const confirm = guard.confirm(async () => true);
    const ran: string[] = [];
    const run = (id: string, text: string) =>
      guard.execute({ toolUse: { id } }, 'type', { text }, async () => { ran.push(text); });
    expect(await confirm({ member: 'type', input: { text: 'one\n' }, toolUse: { id: 't1' } })).toBe(true);
    expect(await confirm({ member: 'type', input: { text: 'two\n' }, toolUse: { id: 't2' } })).toBe(true);
    await expect(run('t1', 'two\n')).rejects.toThrow(/blocked/);
    await run('t2', 'two\n');
    expect(ran).toEqual(['two\n']);
  });
});

// ── Retry approvals: `approve --denial <actionId>` and the approval card ────

describe('a retry approval', () => {
  const NOW = 1_800_000_000_000;
  const ONE = { command: 'echo one two' };
  const VARIANTS: Array<[string, { command: string }]> = [
    ['another blank', { command: 'echo one  two' }],
    ['a tab', { command: 'echo one\ttwo' }],
    ['a line break', { command: 'echo one\ntwo' }],
  ];
  const ACTION_ONE = 'act-1111111111111111';
  const ACTION_TWO = 'act-2222222222222222';
  type Retry = typeof retry;

  function deny(input: unknown, actionId: string, mod: Retry = retry) {
    return mod.recordDenialFingerprint({
      hash: mod.hashToolCall('Bash', input), tool: 'Bash', actionId, cwd: home,
      exactDigest: mod.exactCallDigest('Bash', input),
    }, { home, now: NOW });
  }
  function spend(input: unknown) {
    return retry.consumeRetryGrant({
      hash: retry.hashToolCall('Bash', input),
      origin: { cwd: home, tool: 'Bash' },
      exactDigest: retry.exactCallDigest('Bash', input),
      currentSignals: [],
    }, { home, now: NOW + 1000 });
  }
  const grantOnFile = () => retry.getRetryRow({ actionId: ACTION_ONE }, { home })?.grant;

  it.each(VARIANTS)('from the terminal is spent by the denied call only: %s', (_what, two) => {
    deny(ONE, ACTION_ONE);
    expect(retry.grantRetry({ actionId: ACTION_ONE }, { isInteractive: true }, { home, now: NOW }).ok).toBe(true);
    expect(spend(two)).toBeNull();
    expect(grantOnFile()).toBeDefined();
    expect(grantOnFile()?.consumedAt).toBeUndefined();
    expect(spend(ONE)).not.toBeNull();
    expect(spend(ONE)).toBeNull();
  });

  it.each(VARIANTS)('from a card is spent by the call the card was raised for: %s', (_what, two) => {
    const row = deny(ONE, ACTION_ONE);
    const claim = retry.claimCardLaunch(
      { id: row.id }, { home, now: NOW, windowStartMs: NOW, windowMs: 60_000, actionId: ACTION_ONE },
    );
    expect(claim.ok).toBe(true);
    if (!claim.ok) return;
    deny(two, ACTION_TWO);
    expect(retry.grantRetry({ id: claim.id }, { nonce: claim.nonce }, { home, now: NOW }).ok).toBe(true);
    expect(spend(two)).toBeNull();
    expect(grantOnFile()?.consumedAt).toBeUndefined();
    expect(spend(ONE)).not.toBeNull();
  });

  it('for one call does not count as an approval of another call on the same entry', () => {
    deny(ONE, ACTION_ONE);
    deny(VARIANTS[2][1], ACTION_TWO);
    const auth = { isInteractive: true };
    expect(retry.grantRetry({ actionId: ACTION_ONE }, auth, { home, now: NOW }).ok).toBe(true);
    expect(retry.grantRetry({ actionId: ACTION_TWO }, auth, { home, now: NOW }))
      .toEqual({ ok: false, reason: 'grant-live' });
    const again = retry.grantRetry({ actionId: ACTION_ONE }, auth, { home, now: NOW });
    expect(again.ok && again.alreadyGranted).toBe(true);
  });

  it('is not given for a denial without an exact call record', () => {
    retry.recordDenialFingerprint(
      { hash: retry.hashToolCall('Bash', ONE), tool: 'Bash', actionId: ACTION_ONE, cwd: home }, { home, now: NOW },
    );
    expect(retry.grantRetry({ actionId: ACTION_ONE }, { isInteractive: true }, { home, now: NOW }))
      .toEqual({ ok: false, reason: 'no-exact-record' });
    expect(retry.claimCardLaunch(
      { actionId: ACTION_ONE }, { home, now: NOW, windowStartMs: NOW, windowMs: 60_000, actionId: ACTION_ONE },
    )).toEqual({ ok: false, reason: 'no-exact-record' });
    expect(grantOnFile()).toBeUndefined();
  });

  it.each(VARIANTS)('a denial covers the same call in other whitespace: %s', (_what, two) => {
    const row = deny(ONE, ACTION_ONE);
    expect(retry.grantRetry({ actionId: ACTION_ONE }, { isInteractive: true }, { home, now: NOW }).ok).toBe(true);
    const denied = retry.recordDenySuppression({ id: row.id }, { home, now: NOW });
    expect(denied.ok && denied.revokedGrant).toBe(true);
    const next = deny(two, ACTION_TWO);
    expect(next.id).toBe(row.id);
    expect(next.suppressed).toBe(true);
    expect(spend(two)).toBeNull();
    expect(spend(ONE)).toBeNull();
    expect(retry.grantRetry({ actionId: ACTION_TWO }, { isInteractive: true }, { home, now: NOW }))
      .toMatchObject({ ok: false, reason: 'suppressed' });
  });

  it('is named after the denial it was given for', () => {
    deny(ONE, ACTION_ONE);
    deny(VARIANTS[0][1], ACTION_TWO);
    const auth = { isInteractive: true };
    expect(retry.grantRetry({ actionId: ACTION_ONE }, auth, { home, now: NOW }).ok).toBe(true);
    expect(spend(ONE)?.actionId).toBe(ACTION_ONE);
    expect(retry.grantRetry({ actionId: ACTION_TWO }, auth, { home, now: NOW + 2000 }).ok).toBe(true);
    expect(retry.consumeRetryGrant({
      hash: retry.hashToolCall('Bash', VARIANTS[0][1]),
      origin: { cwd: home, tool: 'Bash' },
      exactDigest: retry.exactCallDigest('Bash', VARIANTS[0][1]),
    }, { home, now: NOW + 3000 })?.actionId).toBe(ACTION_TWO);
  });

  it('is listed as given only for the denial it belongs to', () => {
    const list = (): string => {
      const lines: string[] = [];
      expect(runApprove(['--denial'], { home, now: NOW, interactive: false, log: (m) => { lines.push(m); } })).toBe(0);
      return lines.join('\n');
    };
    deny(ONE, ACTION_ONE);
    expect(retry.grantRetry({ actionId: ACTION_ONE }, { isInteractive: true }, { home, now: NOW }).ok).toBe(true);
    expect(list()).toContain('retry authorised');
    deny(VARIANTS[0][1], ACTION_TWO);
    expect(list()).toContain(ACTION_TWO);
    expect(list()).toContain('needs its own approval');
    expect(list()).not.toContain('retry authorised');
  });

  it('from a card is bound to the action id the card was asked for by', () => {
    deny(ONE, ACTION_ONE);
    deny(VARIANTS[0][1], ACTION_TWO);
    const claim = retry.claimCardLaunch(
      { actionId: ACTION_ONE }, { home, now: NOW, windowStartMs: NOW, windowMs: 60_000 },
    );
    expect(claim.ok).toBe(true);
    if (!claim.ok) return;
    expect(retry.grantRetry({ id: claim.id }, { nonce: claim.nonce }, { home, now: NOW }).ok).toBe(true);
    expect(spend(VARIANTS[0][1])).toBeNull();
    expect(spend(ONE)).not.toBeNull();
  });

  // Last: the module mock stays in place for later imports in this file.
  it.each<[string, number | undefined]>([
    ['another digest version', approvals.EXACT_CALL_DIGEST_VERSION - 1],
    ['no digest version', undefined],
  ])('given with %s is never spent', async (_what, version) => {
    jest.resetModules();
    jest.unstable_mockModule('../defence/iron-dome/action-approvals.js', () => ({
      ...approvals, EXACT_CALL_DIGEST_VERSION: version,
    }));
    const other = await import('../defence/iron-dome/retry-control.js') as Retry;
    expect(other.EXACT_CALL_DIGEST_VERSION).toBe(version);
    deny(ONE, ACTION_ONE, other);
    expect(other.grantRetry({ actionId: ACTION_ONE }, { isInteractive: true }, { home, now: NOW }).ok).toBe(true);
    expect(spend(ONE)).toBeNull();
    // A call that brings no exact digest does not spend it either.
    expect(retry.consumeRetryGrant(
      { hash: retry.hashToolCall('Bash', ONE), origin: { cwd: home, tool: 'Bash' } }, { home, now: NOW + 1000 },
    )).toBeNull();
    expect(grantOnFile()).toBeDefined();
    expect(grantOnFile()?.consumedAt).toBeUndefined();
  });
});
