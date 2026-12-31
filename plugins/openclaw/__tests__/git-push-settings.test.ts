/**
 * A push setting carries the signals of a force or delete push, so an
 * allowlist entry, an approval and a denial for those signals cover it the
 * way they cover the typed push. Where the typed words of a call hold it
 * already, the name of a setting is on the record and releases nothing.
 * Every command is a string; none is run.
 */
import { describe, it, expect } from '@jest/globals';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { autoApproveCovers, createInterceptor, DEFAULT_CONFIG } from '../interceptor.js';
import { evaluateToolCall } from '../../../src/defence/iron-dome/tool-action-guard.js';
import { approveRequest, consumeApproval, denyRequest, recordPending } from '../../../src/defence/iron-dome/action-approvals.js';

const PUSH = ['pu', 'sh'].join('');
const MIRROR = ['mir', 'ror'].join('');
const FORCE = ['git', 'force', PUSH].join('-');
const DELETE = ['git', 'delete', 'branch'].join('-');

/** The typed push, then the settings with the same signal. */
const CALLS: Array<[string, string[]]> = [
  [FORCE, [
    `git ${PUSH} --force origin main`,
    `git config remote.origin.${PUSH} +a:b`,
    `git config remote.origin.${MIRROR} true`,
    `git remote add --${MIRROR} m ../r.git`,
    `git -c remote.origin.${MIRROR}=true ${PUSH} origin`,
    `git clone -c remote.origin.${MIRROR}=true https://example.com/a.git`,
    `git ${PUSH} --${MIRROR} origin`,
    `git ${PUSH} --force-w origin a:b`,
  ]],
  [DELETE, [
    `git ${PUSH} origin :b`,
    `git config remote.origin.${PUSH} :b`,
    `git -c remote.origin.${PUSH}=:b ${PUSH} origin`,
    `git ${PUSH} -d origin b`,
    `git ${PUSH} --prune origin`,
  ]],
];

const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 },
  sensitivity: { level: 'INTERNAL' },
  fragmentation: null,
  auditId: 1,
});

/** How many times the approver was asked, and whether the call went through. */
async function run(command: string, autoApprove: string[], answer: boolean): Promise<{ asked: number; passed: boolean }> {
  const interceptor = createInterceptor(
    { ...DEFAULT_CONFIG, logger: { info: () => {}, warn: () => {} }, actionGuard: { ...DEFAULT_CONFIG.actionGuard, enabled: true, enforce: true, autoApprove } } as any,
    okPipeline as any,
    { evaluateToolCall: evaluateToolCall as any, maxPromptsPerMinute: 10_000 } as any,
  );
  let asked = 0;
  try {
    await interceptor.handleToolCall({ toolName: 'Bash', arguments: { command }, requireApproval: async () => { asked += 1; return answer; } });
    return { asked, passed: true };
  } catch {
    return { asked, passed: false };
  }
}

const ROOT = 'privilege-escalation';
const DROP = ['branch', 'D'].join(' -');

/** A call that is held for its typed words: the action and the signals of those, and the name an option or a setting adds. */
const HELD: Array<[command: string, action: string, signals: string[], record: string[]]> = [
  [`git ${PUSH} --force --prune origin`, 'force_push', [FORCE], [DELETE]],
  [`git ${PUSH} --force -d origin a`, 'force_push', [FORCE], [DELETE]],
  [`git ${PUSH} --force --${MIRROR} origin`, 'force_push', [FORCE], []],
  [`git ${PUSH} --prune origin :a`, 'delete_branch', [DELETE], []],
  [`git ${PUSH} --${MIRROR} origin :a`, 'delete_branch', [DELETE], [FORCE]],
  [`git -c remote.origin.${PUSH}=:b ${PUSH} --force origin`, 'force_push', [FORCE], [DELETE]],
  [`git -c remote.origin.${MIRROR}=true ${PUSH} origin :a`, 'delete_branch', [DELETE], [FORCE]],
  [`git ${PUSH} origin -d 2>&1 --force`, 'force_push', [FORCE], [DELETE]],
  [`git ${PUSH} origin --${MIRROR} 2>&1 :a`, 'delete_branch', [DELETE], [FORCE]],
  [`git config remote.o.${PUSH} :b; git ${PUSH} --force origin`, 'force_push', [FORCE], [DELETE]],
  [`git config remote.o.${MIRROR} true; git ${DROP} x`, 'delete_branch', [DELETE], [FORCE]],
  [`git ${PUSH} --force origin :a`, 'force_push', [FORCE, DELETE], []],
  [`git ${PUSH} --force --delete origin a`, 'force_push', [FORCE, DELETE], []],
  [`sudo git ${PUSH} --${MIRROR} origin`, 'sudo_command', [ROOT], [FORCE]],
  [`sudo git config remote.origin.${MIRROR} true`, 'sudo_command', [ROOT], [FORCE]],
  [`sudo git ${PUSH} --prune origin`, 'sudo_command', [ROOT], [DELETE]],
  [`sudo git remote add --${MIRROR} m ../r.git`, 'sudo_command', [ROOT], [FORCE]],
  [`sudo git config 2>&1 remote.origin.${MIRROR} true`, 'sudo_command', [ROOT], [FORCE]],
  [`sudo systemctl stop x; git ${PUSH} --${MIRROR} origin`, 'sudo_command', [ROOT, 'stop-process-or-service'], [FORCE]],
  [`git ${PUSH} --${MIRROR} origin; sudo ls /root`, 'sudo_command', [ROOT], [FORCE]],
  // The same in the other texts of a call.
  [`bash -c 'git ${PUSH} --force --prune origin'`, 'force_push', [FORCE], [DELETE]],
  [`bash -c 'sudo git config remote.o.${PUSH} :b'`, 'sudo_command', [ROOT], [DELETE]],
  [`echo $(git ${PUSH} --${MIRROR} origin :a)`, 'delete_branch', [DELETE], [FORCE]],
  [`git ${PUSH} \\\n  --force --prune origin`, 'force_push', [FORCE], [DELETE]],
  [`sudo git ${PUSH} \\\n  --mir\\\nror origin`, 'sudo_command', [ROOT], [FORCE]],
  [`git ${PUSH} >log --force --prune origin`, 'force_push', [FORCE], [DELETE]],
  [`>log git ${PUSH} --${MIRROR} 2>err origin :a`, 'delete_branch', [DELETE], [FORCE]],
  ['bash held.sh', 'force_push', [FORCE], [DELETE]],
  ['bash sudo.sh', 'sudo_command', [ROOT], [FORCE]],
];
const SCRIPTS: Record<string, string> = {
  'held.sh': `git ${PUSH} --force --prune origin\n`,
  'sudo.sh': `sudo git config remote.o.${MIRROR} true\n`,
};

/** A call that is allowed for its typed words. */
const FREE: Array<[command: string, action: string, signals: string[]]> = [
  [`git config remote.o.${PUSH} :b; npm publish`, 'delete_branch', [DELETE]],
  [`git reset --hard; git ${PUSH} --${MIRROR} origin`, 'force_push', [FORCE]],
  [`chmod -R 777 .; git config remote.o.${PUSH} +a`, 'force_push', [FORCE]],
  [`git ${PUSH} --${MIRROR} origin`, 'force_push', [FORCE]],
];

describe('what an allowlist entry releases', () => {
  const judge = (command: string) => evaluateToolCall('Bash', { command }, undefined, { resolveScriptSource: path => SCRIPTS[path] ?? null });

  it.each(HELD)('is what it releases for the typed words: %j', (command, action, signals, record) => {
    const v = judge(command);
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous', family: 'exec', action, signals });
    expect((v.extraSignals ?? []).filter(s => s === FORCE || s === DELETE)).toEqual(record);
    const entries = [...new Set([FORCE, DELETE, 'force_push', 'delete_branch', 'sudo_command', 'exec', ROOT, ...signals])];
    for (const entry of [...entries.map(e => [e]), [FORCE, DELETE]]) {
      const released = entry.some(e => e === 'exec' || e === action || signals.includes(e));
      expect({ entry, released: autoApproveCovers(entry, v) }).toEqual({ entry, released });
    }
  });

  it.each(FREE)('is the name of the option or the setting where nothing else holds the call: %s', (command, action, signals) => {
    const v = judge(command);
    expect(v).toMatchObject({ decision: 'require_approval', action, signals });
    expect(v.extraSignals).toBeUndefined();
    expect(autoApproveCovers(signals, v)).toBe(true);
  });
});

describe.each(CALLS)('%s', (signal, commands) => {
  const other = signal === FORCE ? DELETE : FORCE;

  it('an allowlist entry for the signal covers every form, one for another signal none', async () => {
    for (const command of commands) {
      expect({ command, ...await run(command, [signal], false) }).toEqual({ command, asked: 0, passed: true });
      expect({ command, ...await run(command, [other], false) }).toEqual({ command, asked: 1, passed: false });
    }
  });

  it('a yes passes every form, a no stops it', async () => {
    for (const command of commands) {
      expect({ command, ...await run(command, [], true) }).toEqual({ command, asked: 1, passed: true });
      expect({ command, ...await run(command, [], false) }).toEqual({ command, asked: 1, passed: false });
    }
  });

  it('an approval on file covers its own call once; a denied one stays denied', () => {
    const home = mkdtempSync(join(tmpdir(), 'sc-push-settings-'));
    try {
      for (const command of commands) {
        const { signals } = evaluateToolCall('Bash', { command });
        expect({ command, signals }).toEqual({ command, signals: [signal] });
        const entry = { tool: 'Bash', input: { command }, summary: command, signals };
        expect(approveRequest(recordPending(entry, { home }).hash, { home }).ok).toBe(true);
        expect(consumeApproval('Bash', { command: `${command} x` }, { home })).toBeNull();
        expect(consumeApproval('Bash', { command }, { home })?.signals).toEqual([signal]);
        expect(consumeApproval('Bash', { command }, { home })).toBeNull();
        const { hash } = recordPending(entry, { home });
        expect(denyRequest(hash, { home }).ok).toBe(true);
        expect(approveRequest(hash, { home })).toEqual({ ok: false, reason: 'not-found' });
        expect(consumeApproval('Bash', { command }, { home })).toBeNull();
      }
    } finally {
      rmSync(home, { recursive: true, force: true });
    }
  });
});
