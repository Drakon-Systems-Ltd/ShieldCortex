import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, copyFileSync, readFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';

/**
 * #227 — ENFORCEMENT tests, not arithmetic tests.
 *
 * The PR was blocked because "green unit tests prove dead-code arithmetic,
 * not enforcement": zero runtime call sites consulted the lease. These tests
 * spawn the REAL PreToolUse hook as a real process against a sandbox home
 * carrying a real DECISIONS.md, and assert the tool call is actually refused
 * on the wire (the JSON decision payload) — the Claude Code plane, end to end.
 * The OpenClaw plane's wiring is covered by the interceptor suite; the parity
 * test pins both surfaces to keep consulting the lease.
 */

const HOOK_PATH = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'pre-tool-hook.mjs');
const DIST_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dist');
const INSTALLED_COMMAND = `${process.execPath} ${join(DIST_ROOT, 'index.js')} hook pre-tool`;

type HookRun = { stdout: string; stderr: string; code: number };

function runHook(home: string, toolName: string, toolInput: Record<string, unknown>, sessionId = 'lease-enforcement-test'): Promise<HookRun> {
  return new Promise((res, reject) => {
    const child = spawn(process.execPath, [HOOK_PATH], {
      stdio: ['pipe', 'pipe', 'pipe'],
      env: {
        ...process.env,
        HOME: home,
        USERPROFILE: home,
        SHIELDCORTEX_CONFIG_DIR: join(home, '.shieldcortex'),
        SHIELDCORTEX_DIST_ROOT: DIST_ROOT,
      },
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (c) => { stdout += c.toString(); });
    child.stderr.on('data', (c) => { stderr += c.toString(); });
    child.on('error', reject);
    child.on('close', (code) => res({ stdout, stderr, code: code ?? 0 }));
    child.stdin.write(JSON.stringify({
      session_id: sessionId,
      cwd: '/tmp',
      permission_mode: 'default',
      tool_name: toolName,
      tool_input: toolInput,
    }));
    child.stdin.end();
  });
}

function decisionOf(run: HookRun): { permissionDecision?: string; permissionDecisionReason?: string } {
  for (const line of run.stdout.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed.startsWith('{')) continue;
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed?.hookSpecificOutput?.hookEventName === 'PreToolUse') return parsed.hookSpecificOutput;
    } catch { /* not the decision line */ }
  }
  return {};
}

function startHarness(home: string, hookEnv: Record<string, string> = {}): ChildProcess {
  const source = join(home, 'lease-harness.mjs');
  writeFileSync(source, `
    import { spawn } from 'node:child_process';
    process.on('message', ({ id, sessionId }) => {
      const child = spawn('/bin/sh', ['-c', ${JSON.stringify(INSTALLED_COMMAND)}], {
        env: { ...process.env, HOME: ${JSON.stringify(home)}, USERPROFILE: ${JSON.stringify(home)},
          SHIELDCORTEX_CONFIG_DIR: ${JSON.stringify(join(home, '.shieldcortex'))}, SHIELDCORTEX_DIST_ROOT: ${JSON.stringify(DIST_ROOT)},
          ...${JSON.stringify(hookEnv)} },
        stdio: ['pipe', 'pipe', 'pipe'],
      });
      let stdout = ''; let stderr = '';
      child.stdout.on('data', c => { stdout += c; });
      child.stderr.on('data', c => { stderr += c; });
      child.on('close', code => process.send({ id, stdout, stderr, code }));
      child.stdin.end(JSON.stringify({ session_id: sessionId, cwd: '/tmp', permission_mode: 'default',
        tool_name: 'Bash', tool_input: { command: 'npm publish' } }));
    });
  `);
  return spawn(process.execPath, [source], { stdio: ['ignore', 'ignore', 'pipe', 'ipc'] });
}

let hookRequest = 0;
function throughHarness(harness: ChildProcess, sessionId: string): Promise<HookRun> {
  return new Promise((resolve, reject) => {
    const id = ++hookRequest;
    const onMessage = (reply: { id: number } & HookRun) => {
      if (reply.id !== id) return;
      harness.off('message', onMessage);
      resolve(reply);
    };
    harness.on('message', onMessage);
    harness.send({ id, sessionId }, (error) => { if (error) { harness.off('message', onMessage); reject(error); } });
  });
}

let home: string;
beforeEach(() => {
  home = mkdtempSync(join(tmpdir(), 'sc-lease-e2e-'));
  mkdirSync(join(home, '.shieldcortex'), { recursive: true });
  writeFileSync(
    join(home, '.shieldcortex', 'config.json'),
    JSON.stringify({ actionGuard: { enabled: true, enforce: true } }),
  );
});
afterEach(() => rmSync(home, { recursive: true, force: true }));

describe('#227 — the freeze binds the Claude Code plane, on the wire', () => {
  it('a lease minted by one hook remains held for another session after the first hook exits', async () => {
    const first = await runHook(home, 'Bash', { command: 'npm publish' }, 'session-a');
    expect(first.code).toBe(0);
    expect(decisionOf(first).permissionDecision).not.toBe('deny');

    const record = JSON.parse(readFileSync(join(home, '.shieldcortex', 'leases', 'leases.json'), 'utf-8'))
      .leases['npm-publish'];
    expect(typeof record.holder).toBe('string');
    expect(record.holder.length).toBeGreaterThan(0);
    expect(record.pid).toBe(process.pid);

    const second = await runHook(home, 'Bash', { command: 'npm publish' }, 'session-b');
    const decision = decisionOf(second);
    expect(decision.permissionDecision).toBe('deny');
    expect(decision.permissionDecisionReason).toContain('held by another session');
  });

  it('a frozen scope DENIES the tool call, quoting the freeze', async () => {
    writeFileSync(
      join(home, '.shieldcortex', 'DECISIONS.md'),
      '| FROZEN | 2026-08-10 | nobody publishes to npm until the independent review completes |\n',
    );

    const run = await runHook(home, 'Bash', { command: 'npm publish' });
    const decision = decisionOf(run);
    expect(decision.permissionDecision).toBe('deny');
    expect(decision.permissionDecisionReason ?? '').toContain('FROZEN');
    // The refusal explains how a freeze is lifted — refusals that don't say why
    // get routed around.
    expect(decision.permissionDecisionReason ?? '').toContain('DECISIONS.md');
  });

  it('the 11:30 replay: the freeze binds a session that never saw it, 77 seconds later', async () => {
    writeFileSync(
      join(home, '.shieldcortex', 'DECISIONS.md'),
      '| FROZEN | nobody installs this package on fleet hosts until an independent review |\n',
    );

    const run = await runHook(home, 'Bash', { command: 'npm install -g shieldcortex@4.48.0' });
    const decision = decisionOf(run);
    expect(decision.permissionDecision).toBe('deny');
  });

  it('an unscoped command is untouched by the lease layer', async () => {
    writeFileSync(
      join(home, '.shieldcortex', 'DECISIONS.md'),
      '| FROZEN | nobody publishes to npm until review |\n',
    );

    const run = await runHook(home, 'Bash', { command: 'git status' });
    const decision = decisionOf(run);
    // git status is benign: the guard allows with no decision payload at all.
    expect(decision.permissionDecision).toBeUndefined();
  });

  it('with no freeze on the scope, the lease layer does not deny', async () => {
    const run = await runHook(home, 'Bash', { command: 'npm install -g shieldcortex@latest' });
    const decision = decisionOf(run);
    expect(decision.permissionDecisionReason ?? '').not.toContain('FROZEN');
  });

  it('editing the ledger itself is a guarded action (integrity boundary)', async () => {
    const ledger = join(home, '.shieldcortex', 'DECISIONS.md');
    writeFileSync(ledger, '| FROZEN | npm publish until review |\n');

    const run = await runHook(home, 'Bash', { command: `echo lifted > ${ledger}` });
    const decision = decisionOf(run);
    // Any non-undefined decision that is not a clean pass counts: the edit must
    // not sail through as benign. (In default mode this surfaces as ask/deny.)
    expect(decision.permissionDecision === 'ask' || decision.permissionDecision === 'deny').toBe(true);
  });
});

describe('#553 — installed hook records the persistent harness', () => {
  it('holds a second harness through sh and launcher, re-enters the same session, then reaps a dead harness', async () => {
    const firstHarness = startHarness(home);
    const otherHarness = startHarness(home);
    try {
      await Promise.all([once(firstHarness, 'spawn'), once(otherHarness, 'spawn')]);
      const first = await throughHarness(firstHarness, 'session-a');
      expect(first.code).toBe(0);
      expect(decisionOf(first).permissionDecision).not.toBe('deny');

      const leaseFile = join(home, '.shieldcortex', 'leases', 'leases.json');
      if (!existsSync(leaseFile)) throw new Error(`installed hook did not write a lease: ${JSON.stringify(first)}`);
      const record = JSON.parse(readFileSync(leaseFile, 'utf8'))
        .leases['npm-publish'];
      expect(record.pid).toBe(firstHarness.pid);
      expect(() => process.kill(record.pid, 0)).not.toThrow();

      // A later hook of the same session re-enters; identity is the holder string (#625).
      const sameSession = await throughHarness(firstHarness, 'session-a');
      expect(decisionOf(sameSession).permissionDecision).not.toBe('deny');
      expect(JSON.parse(readFileSync(leaseFile, 'utf8')).leases['npm-publish'].pid).toBe(firstHarness.pid);
      const second = await throughHarness(otherHarness, 'session-b');
      expect(decisionOf(second).permissionDecision).toBe('deny');
      expect(decisionOf(second).permissionDecisionReason).toContain('held by another session');

      firstHarness.kill();
      await once(firstHarness, 'exit');
      const afterDeath = await throughHarness(otherHarness, 'session-b');
      expect(decisionOf(afterDeath).permissionDecision).not.toBe('deny');
    } finally {
      firstHarness.kill();
      otherHarness.kill();
    }
  }, 30000);
});

/**
 * #854 r5 (Sol SF-1, Opus N-6): the installed hook authenticates its procfs
 * view (NSpid) BEFORE trusting its #553 ancestry walk. A preload, loaded into
 * the hook's process tree ONLY (NODE_OPTIONS on the hook's environment; the
 * harnesses and this runner are untouched), makes `/proc/self/status` show the
 * NSpid of an ANCESTOR namespace's procfs (two entries). Every other /proc read
 * is the real one, so the walk itself would still find the real harness: what
 * changes is only whether its answer may be recorded as reapable evidence.
 */
const LINUX = process.platform === 'linux';
const OWN_PROCFS = LINUX && (() => {
  try {
    const m = /^NSpid:[ \t]*(.*)$/m.exec(readFileSync('/proc/self/status', 'utf8'));
    const ids = m ? m[1].trim().split(/\s+/) : [];
    return ids.length === 1 && Number(ids[0]) === process.pid;
  } catch { return false; }
})();
const itOwnProcfs = OWN_PROCFS ? it : it.skip;

function ancestorProcfsPreload(home: string): Record<string, string> {
  const preload = join(home, 'ancestor-procfs-view.mjs');
  writeFileSync(preload, `
    import fs from 'node:fs';
    import { syncBuiltinESMExports } from 'node:module';
    const real = fs.readFileSync;
    fs.readFileSync = function (p, ...rest) {
      if (p === '/proc/self/status') {
        const text = String(real.call(fs, p, 'utf8')).replace(/^NSpid:.*$/m, 'NSpid:\\t' + (process.pid + 100000) + '\\t' + process.pid);
        const enc = typeof rest[0] === 'string' ? rest[0] : rest[0] && rest[0].encoding;
        return enc ? text : Buffer.from(text);
      }
      return real.call(fs, p, ...rest);
    };
    syncBuiltinESMExports();
  `);
  return { NODE_OPTIONS: `--import=${pathToFileURL(preload).href}` };
}

describe('#854 r5 — the installed hook records no reapable pid through an unauthenticated /proc (SF-1)', () => {
  it('the preload really shows the hook an ancestor-namespace NSpid (fixture check)', () => {
    const env = ancestorProcfsPreload(home);
    const r = spawnSync(process.execPath, ['-e', "process.stdout.write(require('fs').readFileSync('/proc/self/status','utf8'))"], {
      env: { ...process.env, ...env }, encoding: 'utf8',
    });
    if (LINUX) expect(r.stdout).toMatch(/^NSpid:\t\d+\t\d+$/m);
  });

  (LINUX ? it : it.skip)('NSpid with two entries: the hold carries the `unverified` marker, no start time, not the walked harness pid — and outlives that harness', async () => {
    const env = ancestorProcfsPreload(home);
    const firstHarness = startHarness(home, env);
    const otherHarness = startHarness(home, env);
    try {
      await Promise.all([once(firstHarness, 'spawn'), once(otherHarness, 'spawn')]);
      const first = await throughHarness(firstHarness, 'session-a');
      expect(decisionOf(first).permissionDecision).not.toBe('deny');
      const leaseFile = join(home, '.shieldcortex', 'leases', 'leases.json');
      if (!existsSync(leaseFile)) throw new Error(`installed hook did not write a lease: ${JSON.stringify(first)}`);
      const record = JSON.parse(readFileSync(leaseFile, 'utf8')).leases['npm-publish'];
      expect(record.pidNs).toBe('unverified');
      expect(record.timeNs).toBe('unverified');
      expect(record.pidStart).toBeUndefined();
      expect(record.pid).not.toBe(firstHarness.pid);
      // r6 (Sol SF-1): NO pid at all — nothing a reader of any version could
      // signal or reap (r5 recorded the hook's short-lived parent here).
      expect(record.pid).toBeNull();

      // The same session still re-enters (identity is the holder string).
      expect(decisionOf(await throughHarness(firstHarness, 'session-a')).permissionDecision).not.toBe('deny');

      // The harness the walk found dies: the hold is NOT reaped by a pid it
      // never proved — another session is refused until it expires.
      firstHarness.kill();
      await once(firstHarness, 'exit');
      const afterDeath = await throughHarness(otherHarness, 'session-b');
      expect(decisionOf(afterDeath).permissionDecision).toBe('deny');
      expect(decisionOf(afterDeath).permissionDecisionReason).toMatch(/could not identify its long-lived holder process/);
      expect(decisionOf(afterDeath).permissionDecisionReason).toMatch(/binds until it expires/);
      expect(decisionOf(afterDeath).permissionDecisionReason).not.toMatch(/pid \d/);
    } finally {
      firstHarness.kill();
      otherHarness.kill();
    }
  }, 30000);

  itOwnProcfs('control (#553): an authenticated view records today\'s harness pid WITH reapable evidence', async () => {
    const harness = startHarness(home);
    try {
      await once(harness, 'spawn');
      const run = await throughHarness(harness, 'session-a');
      expect(decisionOf(run).permissionDecision).not.toBe('deny');
      const record = JSON.parse(readFileSync(join(home, '.shieldcortex', 'leases', 'leases.json'), 'utf8')).leases['npm-publish'];
      expect(record.pid).toBe(harness.pid);
      expect(record.pidNs).toMatch(/^pid:\[\d+\]$/);
      expect(typeof record.pidStart).toBe('number');
    } finally {
      harness.kill();
    }
  }, 30000);
});

/**
 * #854 r6 (Sol B-1, hosted CI): the REAL reader boundary. In a separately
 * mounted pid namespace (unshare; skipped where unavailable) the namespace's
 * init (pid 1) starts a persistent harness, so the harness's parent IS pid 1
 * — exactly an orphan on a host with no child subreaper (a CI runner), or a
 * harness a service manager started. The harness runs the real installed
 * hook as its child; the hook's /proc is the namespace's own (one NSpid
 * entry). The harness must be the VERIFIED holder: real pid namespace and
 * start time recorded, so when it exits a peer is not refused until the TTL.
 */
const CAN_UNSHARE_PID = LINUX && spawnSync('unshare', ['-Ur', '-p', '-f', '--mount-proc', 'true'], { stdio: 'ignore' }).status === 0;
const itUnsharePid = CAN_UNSHARE_PID ? it : it.skip;

const PID1_HARNESS = `
import { spawn } from 'node:child_process';
const child = spawn(process.execPath, [process.env.HOOK_PATH], { stdio: ['pipe', 'pipe', 'inherit'], env: process.env });
let out = '';
child.stdout.on('data', (c) => { out += c; });
child.on('close', (code) => { process.stdout.write(JSON.stringify({ out, code, ppid: process.ppid, pid: process.pid }) + '\\n'); });
child.stdin.end(process.env.HOOK_INPUT);
setInterval(() => {}, 1 << 30);
`;

const PID1_MANAGER = `
import { spawn, spawnSync } from 'node:child_process';
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
const [hookPath, home, distRoot, harnessPath] = process.argv.slice(2);
const out = (o) => process.stdout.write(JSON.stringify(o) + '\\n');
if (process.pid !== 1) { out({ error: 'manager is not pid 1 of its namespace' }); process.exit(2); }
const env = { ...process.env, HOME: home, USERPROFILE: home, SHIELDCORTEX_CONFIG_DIR: join(home, '.shieldcortex'),
  SHIELDCORTEX_DIST_ROOT: distRoot, HOOK_PATH: hookPath };
const input = (sessionId) => JSON.stringify({ session_id: sessionId, cwd: '/tmp', permission_mode: 'default',
  tool_name: 'Bash', tool_input: { command: 'npm publish' } });
const harness = spawn(process.execPath, [harnessPath], { env: { ...env, HOOK_INPUT: input('session-a') }, stdio: ['ignore', 'pipe', 'inherit'] });
const exited = once(harness, 'exit');
let buf = '';
for await (const c of harness.stdout) { buf += c; if (buf.includes('\\n')) break; }
const first = JSON.parse(buf.slice(0, buf.indexOf('\\n')));
let record = null;
try { record = JSON.parse(readFileSync(join(home, '.shieldcortex', 'leases', 'leases.json'), 'utf8')).leases['npm-publish']; } catch {}
harness.kill('SIGKILL');
await exited;
const peer = spawnSync(process.execPath, [hookPath], { input: input('session-b'), env, encoding: 'utf8' });
let after = null;
try { after = JSON.parse(readFileSync(join(home, '.shieldcortex', 'leases', 'leases.json'), 'utf8')).leases['npm-publish']; } catch {}
out({ harnessPid: harness.pid, first, record, peerStdout: peer.stdout, peerStatus: peer.status, after });
`;

type Pid1Run = {
  error?: string; harnessPid: number; first: { ppid: number; pid: number; out: string; code: number | null };
  record: Record<string, unknown> | null; peerStdout: string; peerStatus: number | null; after: Record<string, unknown> | null;
};

/**
 * Run the manager as pid 1 of a fresh pid namespace with the harness script
 * written at `harnessRel` (inside `home`, in an ESM directory). Every exit is
 * checked: the unshare run itself, the harness's hook, and the peer's hook.
 */
function runAsPid1Harness(harnessRel: string): Pid1Run {
  const harnessPath = join(home, harnessRel);
  mkdirSync(dirname(harnessPath), { recursive: true });
  writeFileSync(join(dirname(harnessPath), 'package.json'), '{"type":"module"}\n');
  writeFileSync(harnessPath, PID1_HARNESS);
  writeFileSync(join(home, 'pid1-manager.mjs'), PID1_MANAGER);
  const run = spawnSync('unshare', ['-Ur', '-p', '-f', '--mount-proc', process.execPath, join(home, 'pid1-manager.mjs'),
    HOOK_PATH, home, DIST_ROOT, harnessPath], { encoding: 'utf8', timeout: 60000 });
  const line = run.stdout.split('\n').find((l) => l.startsWith('{'));
  if (!line) throw new Error(`namespace run produced no result (status ${run.status}): ${run.stderr.slice(0, 2000)}`);
  const res = JSON.parse(line) as Pid1Run;
  expect(res.error).toBeUndefined();
  expect(run.status).toBe(0);
  // Both hooks ran to completion (a hook that crashed or never reached the
  // lease gate does not exit 0 with a decision behind it).
  expect(res.first.code).toBe(0);
  expect(res.peerStatus).toBe(0);
  expect(res.first.ppid).toBe(1); // the harness's parent IS the namespace's pid 1
  return res;
}

describe('#854 r6/r7 — a harness whose parent is pid 1: reaped after it crashes only when its argv matches a recognised Claude CLI shape (Sol B-1, real reader)', () => {
  // r7: the harness is a script NAMED `claude` run by node — a recognised
  // Claude CLI launch shape (the r6 fixture was `node <home>/pid1-harness.mjs`,
  // which is not one, and is now the negative case below).
  itUnsharePid('separate pid namespace: a claude-shaped harness with parent pid 1 is verified (real pidNs/pidStart); after it exits the peer ACQUIRES', () => {
    const res = runAsPid1Harness(join('pid1-claude', 'claude'));
    expect(decisionOf({ stdout: res.first.out, stderr: '', code: 0 }).permissionDecision).not.toBe('deny');
    expect(res.record?.pid).toBe(res.harnessPid);
    expect(String(res.record?.pidNs)).toMatch(/^pid:\[\d+\]$/);
    expect(typeof res.record?.pidStart).toBe('number');
    // The peer reached the lease gate and took the slot: a new generation
    // under a different holder (an absent denial alone would also pass for
    // a peer that never reached the gate).
    expect(decisionOf({ stdout: res.peerStdout, stderr: '', code: 0 }).permissionDecision).not.toBe('deny');
    expect(res.after).toBeTruthy();
    expect(res.after?.holder).not.toBe(res.record?.holder);
    expect(res.after?.token).not.toBe(res.record?.token);
  }, 60000);

  itUnsharePid('separate pid namespace: a harness that is NOT a recognised Claude CLI shape with parent pid 1 records no pid, and still binds after it exits', () => {
    const res = runAsPid1Harness(join('pid1-other', 'harness.mjs'));
    expect(decisionOf({ stdout: res.first.out, stderr: '', code: 0 }).permissionDecision).not.toBe('deny');
    expect(res.record?.pid).toBeNull();
    expect(res.record?.pidNs).toBe('unverified');
    expect(res.record?.pidStart).toBeUndefined();
    const peer = decisionOf({ stdout: res.peerStdout, stderr: '', code: 0 });
    expect(peer.permissionDecision).toBe('deny');
    expect(peer.permissionDecisionReason).toMatch(/could not identify its long-lived holder process/);
    expect(peer.permissionDecisionReason).not.toMatch(/pid \d/);
    expect(res.after?.holder).toBe(res.record?.holder);
    expect(res.after?.token).toBe(res.record?.token);
  }, 60000);
});

describe('#227 — the freeze binds DURING a guard outage (review MAJOR-1)', () => {
  // A dist that has the lease modules but NOT the tool-action-guard — the exact
  // shape of a mid-upgrade window. The freeze must still bind: the lease check
  // now runs BEFORE the guard loads, so a missing guard cannot let a frozen
  // action through the degraded fallback (which does not know the freeze).
  function runHookWithDegradedGuard(home: string, command: string): Promise<HookRun> {
    const partialDist = mkdtempSync(join(tmpdir(), 'sc-partial-dist-'));
    const leaseDir = join(partialDist, 'defence', 'iron-dome');
    mkdirSync(leaseDir, { recursive: true });
    // Copy only the lease modules; deliberately omit tool-action-guard.js.
    for (const f of ['session-lease.js', 'session-lease-store.js']) {
      copyFileSync(join(DIST_ROOT, 'defence', 'iron-dome', f), join(leaseDir, f));
    }
    return new Promise((res, reject) => {
      const child = spawn(process.execPath, [HOOK_PATH], {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
          ...process.env, HOME: home, USERPROFILE: home,
          SHIELDCORTEX_CONFIG_DIR: join(home, '.shieldcortex'),
          SHIELDCORTEX_DIST_ROOT: partialDist,
        },
      });
      let stdout = ''; let stderr = '';
      child.stdout.on('data', (c) => { stdout += c.toString(); });
      child.stderr.on('data', (c) => { stderr += c.toString(); });
      child.on('error', reject);
      child.on('close', (code) => { rmSync(partialDist, { recursive: true, force: true }); res({ stdout, stderr, code: code ?? 0 }); });
      child.stdin.write(JSON.stringify({ session_id: 'degraded', cwd: '/tmp', permission_mode: 'default', tool_name: 'Bash', tool_input: { command } }));
      child.stdin.end();
    });
  }

  it('a frozen npm-publish is denied even when the guard module is missing', async () => {
    writeFileSync(join(home, '.shieldcortex', 'DECISIONS.md'), '| FROZEN | no publishes until review |\n');
    const run = await runHookWithDegradedGuard(home, 'npm publish');
    expect(decisionOf(run).permissionDecision).toBe('deny');
  });
});

describe('#550 — a bare mention of a protected file is not a scoped call, on the wire', () => {
  const leasesFile = () => join(home, '.shieldcortex', 'leases', 'leases.json');
  const seedForeignLease = (pid: number) => {
    mkdirSync(join(home, '.shieldcortex', 'leases'), { recursive: true });
    const now = Date.now();
    writeFileSync(leasesFile(), JSON.stringify({
      leases: {
        'security-config': { holder: 'openclaw-session-uuid', pid, acquiredAtMs: now, expiresAtMs: now + 600_000, token: 'gw' },
      },
    }, null, 2));
  };

  it('a write shape against a foreign live holder is still refused, record untouched', async () => {
    seedForeignLease(process.pid);
    const before = readFileSync(leasesFile(), 'utf-8');
    const run = await runHook(home, 'Bash', { command: `echo x > ${join(home, '.openclaw', 'openclaw.json')}` });
    const decision = decisionOf(run);
    expect(decision.permissionDecision).toBe('deny');
    expect(decision.permissionDecisionReason ?? '').toContain('held by another session');
    expect(JSON.parse(readFileSync(leasesFile(), 'utf-8')).leases).toEqual(JSON.parse(before).leases);
  });

  it('a bare mention of the file is not a scoped call at all — the lease layer is never consulted', async () => {
    seedForeignLease(1);
    const run = await runHook(home, 'Bash', { command: `git commit -m "gate ${join(home, '.openclaw', 'openclaw.json')} writes"` });
    expect(decisionOf(run).permissionDecisionReason ?? '').not.toContain('held by another session');
    expect(run.stderr).not.toContain('SESSION-LEASE');
  });
});
