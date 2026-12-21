import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHmac } from 'node:crypto';
import fs, {
  existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { actionLeaseAdapters } from '../../plugins/openclaw/index.js';
import * as defence from '../defence/index.js';
import { evaluateToolCallLease, holderLiveness } from '../defence/iron-dome/session-lease-store.js';
import { proveCrossPlaneHolder, readProcessInfo } from '../defence/iron-dome/session-lease-cross-plane.js';

/**
 * #854 fold r3 (PR #1199 seat findings at 579e7925), and fold r4 (seat r2
 * findings at 41a134e0, the "#854 r4" blocks at the end). Every rule here is the
 * same one: anything not POSITIVELY proven keeps the OLD refusal, or the OLD
 * liveness answer.
 *
 *   B1 — the second gate re-enters only the exact hold generation the proof
 *        described; a changed hold, a null/throwing retry, a failed proof or
 *        an unreadable lease file keeps the ORIGINAL refusal; a freeze wins.
 *   B2 — the store listing is a validated snapshot in which the caller's own
 *        row passes the first read's checks again; malformed rows are
 *        inconclusive, never "names nothing".
 *   B3 — the proof is Linux-only, reads argv losslessly, and counts only real
 *        option tokens.
 *   B4 — a start time proves death only within one pid namespace, one time
 *        namespace, and a procfs that indexes the reader's pid namespace; a
 *        new writer that cannot read its namespaces marks them unknown.
 *
 * The inputs below are passed through loose casts on purpose: the file must
 * also COMPILE against the pre-fold source, so each test can be shown to fail
 * there by assertion rather than by a type error.
 */

const DIST_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dist');
const SALT = 'ef'.repeat(32);
const COMMAND = 'npm publish';
const SCOPE = 'npm-publish';
const AGENT = 'main';
const LINUX = process.platform === 'linux';
const itLinux = LINUX ? it : it.skip;
// Tests that read this process's time namespace (`/proc/self/ns/time`) need
// the link; it is missing on kernels before 5.6 (or without CONFIG_TIME_NS).
// There they are skipped, not errored.
const HAS_TIME_NS_LINK = LINUX && existsSync('/proc/self/ns/time');
const itTimeNs = HAS_TIME_NS_LINK ? it : it.skip;

const OC_SESSION = '52bc8d3b-2aa5-42ff-a47b-83a5ee4e528c';
const OC_KEY = 'agent:main:cron:c1d068ed:run:1';
const A = '197aad1c-fc24-4a75-90dc-2c57712a7090';
const B = '7a7a7a7a-1111-4111-8111-111111111111';

let home: string;
let stateDir: string;
const children: ChildProcess[] = [];
/** Process groups this file's fixtures lead (spawned detached): cleanup kills each whole group. */
const fixtureGroups: number[] = [];
const savedEnv: Record<string, string | undefined> = {};
const ENV_KEYS = ['SHIELDCORTEX_CONFIG_DIR', 'SHIELDCORTEX_SESSION_SALT'] as const;

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'sc-lease-854r3-')));
  stateDir = join(home, '.shieldcortex');
  mkdirSync(stateDir, { recursive: true });
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  // The in-process store resolves its state dir and salt from these two, so
  // nothing here reaches a real home or a live lease file.
  process.env.SHIELDCORTEX_CONFIG_DIR = stateDir;
  process.env.SHIELDCORTEX_SESSION_SALT = SALT;
});

afterEach(() => {
  jest.restoreAllMocks();
  for (const g of fixtureGroups.splice(0)) { try { process.kill(-checkedPid(g), 'SIGKILL'); } catch { /* gone */ } }
  for (const c of children.splice(0)) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  rmSync(home, { recursive: true, force: true });
});

function keyFor(id: string): string {
  return `sc-${createHmac('sha256', SALT).update(`action-guard-session:${id}`).digest('hex').slice(0, 16)}`;
}

/** A pid a fixture may track or signal: a positive integer above 1, from a launch that succeeded. */
function checkedPid(pid: unknown): number {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 1) throw new Error(`fixture launch gave no usable pid (${String(pid)})`);
  return pid;
}

const IDLE = "process.stdout.write('ready\\n'); setInterval(() => {}, 1 << 30);\n";

/** The idle script: `idle.mjs`, or (asClaude) a script NAMED `claude` in its own ESM directory — the npm CLI shape. */
function idleScript(asClaude: boolean): string {
  if (!asClaude) {
    writeFileSync(join(home, 'idle.mjs'), IDLE);
    return join(home, 'idle.mjs');
  }
  mkdirSync(join(home, 'bin'), { recursive: true });
  writeFileSync(join(home, 'bin', 'package.json'), '{"type":"module"}\n');
  writeFileSync(join(home, 'bin', 'claude'), IDLE);
  return join(home, 'bin', 'claude');
}

/**
 * A real, idle child of this process whose argv carries `args` after the
 * script. Readiness handshake: resolves only once the child has printed
 * `ready` (so its argv is the node one); a launch error, or an exit before
 * that, REJECTS — the test fails instead of going on with a half-started pid.
 * The child leads its own process group, tracked before any wait.
 */
function idleChild(args: string[] = [], opts: { asClaude?: boolean } = {}): Promise<number> {
  const child = spawn(process.execPath, [idleScript(opts.asClaude === true), ...args], { stdio: ['ignore', 'pipe', 'ignore'], detached: true });
  children.push(child);
  if (typeof child.pid === 'number' && child.pid > 1) fixtureGroups.push(child.pid);
  return new Promise<number>((res, reject) => {
    let settled = false;
    const settle = (fn: () => void) => { if (!settled) { settled = true; fn(); } };
    let buf = '';
    child.stdout?.on('data', (c) => {
      buf += c.toString();
      if (buf.includes('ready\n')) settle(() => { try { res(checkedPid(child.pid)); } catch (err) { reject(err); } });
    });
    child.on('error', (err) => settle(() => reject(err)));
    child.on('exit', (code, sig) => settle(() => reject(new Error(`idle child exited before it was ready (${code ?? sig})`))));
  });
}

function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('dead-pid fixture failed');
  return checkedPid(Number(r.stdout));
}

const ownPidNs = () => readlinkSync('/proc/self/ns/pid');
const ownTimeNs = () => readlinkSync('/proc/self/ns/time');

function startTimeOf(pid: number): number {
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
  return Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]);
}

const leasesFile = () => join(stateDir, 'leases', 'leases.json');

function writeLease(rec: Record<string, unknown>): void {
  const now = Date.now();
  mkdirSync(join(stateDir, 'leases'), { recursive: true });
  writeFileSync(leasesFile(), JSON.stringify({
    leases: { [SCOPE]: { acquiredAtMs: now - 4000, expiresAtMs: now + 600_000, token: 'tok-proven', ...rec } },
  }));
}

function record(): Record<string, unknown> | undefined {
  if (!existsSync(leasesFile())) return undefined;
  try { return JSON.parse(readFileSync(leasesFile(), 'utf8')).leases?.[SCOPE]; } catch { return undefined; }
}

function patchRecord(patch: (rec: Record<string, unknown>) => void): void {
  const file = JSON.parse(readFileSync(leasesFile(), 'utf8'));
  patch(file.leases[SCOPE]);
  writeFileSync(leasesFile(), JSON.stringify(file));
}

/** A hold exactly as the real writer stamps it, for a live process this gateway can see. */
function writeRealHold(pid: number, extra: Record<string, unknown> = {}): void {
  writeLease({ holder: keyFor(A), pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(pid), ...extra });
}

type Gate = { decision: { verdict: string; reason: string }; acquired?: boolean; crossPlaneReentered?: boolean } | null;

/**
 * The OpenClaw plane's production adapter over the real defence module, with
 * two seams: the proof (`prove`, by default "same" after running `duringProof`
 * — the window between the proof and the second gate) and a recorder around
 * the real evaluateToolCallLease, so the ORIGINAL gate object is known.
 */
function bridgedPlane(opts: {
  duringProof?: () => void;
  prove?: (input: { held: { holder: string } }) => unknown;
  retry?: (real: (o: Record<string, unknown>) => unknown, o: Record<string, unknown>) => unknown;
} = {}) {
  const gates: unknown[] = [];
  const evaluate = (tool: string, args: Record<string, unknown>, o: Record<string, unknown>) => {
    const real = (x: Record<string, unknown>) => defence.evaluateToolCallLease(tool, args, x as never);
    const r = gates.length >= 1 && opts.retry ? opts.retry(real, o) : real(o);
    gates.push(r);
    return r;
  };
  const prove = opts.prove ?? (async (input: { held: { holder: string } }) => {
    opts.duringProof?.();
    return { verdict: 'same', holder: input.held.holder };
  });
  const mod = { ...defence, evaluateToolCallLease: evaluate, proveCrossPlaneHolder: prove };
  const adapters = actionLeaseAdapters(mod as never, { sessionStore: () => ({}) });
  const check = () => Promise.resolve(
    adapters.checkActionLease!('exec', { command: COMMAND }, OC_SESSION, { sessionKey: OC_KEY, agentId: AGENT } as never),
  ) as Promise<Gate>;
  return { gates, check };
}

// ── B1 ──────────────────────────────────────────────────────────────────────

describe('#854 r3 B1 — the second gate re-enters only the exact hold the proof described', () => {
  itTimeNs('control: an unchanged hold is re-entered (never taken over), and says so', async () => {
    const pid = await idleChild();
    writeRealHold(pid);
    const before = record();
    const { gates, check } = bridgedPlane();
    const res = await check();
    expect((gates[0] as Gate)?.decision.verdict).toBe('held');
    expect(res?.decision.verdict).toBe('allow');
    expect(res?.crossPlaneReentered).toBe(true);
    expect(res?.acquired).not.toBe(true);
    expect(record()).toEqual(before);
  });

  const replacements: Array<[string, (pid: number, other: number) => void]> = [
    ['a different pid (another live process) under the same key', (_p, other) => patchRecord((r) => { r.pid = other; r.pidStart = startTimeOf(other); })],
    ['a different start time for the same pid (a new instance)', () => patchRecord((r) => { r.pidStart = (r.pidStart as number) + 1; })],
    ['a different write token (a new hold generation)', () => patchRecord((r) => { r.token = 'tok-replacement'; })],
    ['a foreign pid namespace', () => patchRecord((r) => { r.pidNs = 'pid:[1]'; })],
    ['a different time namespace', () => patchRecord((r) => { r.timeNs = 'time:[1]'; })],
    ['a different acquisition time', () => patchRecord((r) => { r.acquiredAtMs = (r.acquiredAtMs as number) + 1; })],
  ];
  for (const [what, mutate] of replacements) {
    itTimeNs(`retry sees a replacement hold — ${what}: the ORIGINAL refusal, unchanged`, async () => {
      const pid = await idleChild();
      const other = await idleChild();
      writeRealHold(pid);
      const { gates, check } = bridgedPlane({ duringProof: () => mutate(pid, other) });
      const res = await check();
      expect((gates[0] as Gate)?.decision.verdict).toBe('held');
      expect(res).toBe(gates[0]);
      expect(record()?.holder).toBe(keyFor(A));
    });
  }

  itTimeNs('the retry returns null: the ORIGINAL refusal, not "no lease"', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({ retry: () => null });
    const res = await check();
    expect(res).not.toBeNull();
    expect(res).toBe(gates[0]);
  });

  itTimeNs('the retry throws: the ORIGINAL refusal', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({ retry: () => { throw new Error('retry broke'); } });
    await expect(check()).resolves.toBe(gates[0]);
  });

  itTimeNs('the prover rejects: the ORIGINAL refusal, never a rejection the interceptor would read as no-lease', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({ prove: async () => { throw new Error('proof broke'); } });
    await expect(check()).resolves.toBe(gates[0]);
  });

  itTimeNs('the prover throws synchronously: the ORIGINAL refusal', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({ prove: () => { throw new Error('proof broke'); } });
    await expect(check()).resolves.toBe(gates[0]);
  });

  itTimeNs('a corrupt lease file in the retry is "cannot know", never "free": refused, nothing acquired', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({ duringProof: () => writeFileSync(leasesFile(), '{"leases": {') });
    const res = await check();
    expect(res?.decision.verdict).not.toBe('allow');
    expect(res).toBe(gates[0]);
    expect(record()).toBeUndefined();
  });

  itTimeNs('the scope is freed between proof and retry: the ORIGINAL refusal, and the retry acquires nothing', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({ duringProof: () => rmSync(leasesFile()) });
    const res = await check();
    expect(res).toBe(gates[0]);
    expect(record()).toBeUndefined();
  });

  itTimeNs('a retry that allows WITHOUT confirming the hold (a dist that ignores the strict re-entry) is not honoured, and its lease is handed back', async () => {
    writeRealHold(await idleChild());
    const { gates, check } = bridgedPlane({
      duringProof: () => rmSync(leasesFile()),
      // Strip the strict re-entry, as a store that does not know it would.
      retry: (real, o) => real({ self: o.self }),
    });
    const res = await check();
    expect((gates[1] as Gate)?.decision.verdict).toBe('allow');
    expect(res).toBe(gates[0]);
    expect(record()).toBeUndefined();
  });

  itTimeNs('a FREEZE seen in the retry still wins', async () => {
    writeRealHold(await idleChild());
    const { check } = bridgedPlane({
      duringProof: () => writeFileSync(join(stateDir, 'DECISIONS.md'), '| FROZEN | nobody publishes to npm until the review completes |\n'),
    });
    const res = await check();
    expect(res?.decision.verdict).toBe('frozen');
  });
});

// ── B2 / B3 (injected process table and host store) ────────────────────────

const GATEWAY = 1000;
const NS = 'pid:[4026531836]';
const TNS = 'time:[4026531834]';
const UID = 1000;
const START = 777;
const SK = OC_KEY;
const SID = OC_SESSION;
const claudeArgv = (...flags: string[]) => ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js', '-p', ...flags];
type Hop = { ppid: number; argv: string[] };

const liveEntry = (id: string, extra: Record<string, unknown> = {}) => ({
  sessionId: SID, cliSessionIds: { 'claude-cli': id }, cliSessionBindings: { 'claude-cli': { sessionId: id } }, ...extra,
});

function storeOf(entry: unknown, rows: unknown) {
  return { getSessionEntryAsync: async () => entry, listSessionEntriesAsync: async () => rows };
}

/** proveCrossPlaneHolder over an injected table; inputs for both the pre- and post-fold signatures. */
function prove(table: Record<number, Hop | null>, opts: { store?: unknown; platform?: string; pid?: number; read?: (pid: number) => unknown } = {}) {
  const read = opts.read ?? ((pid: number) => {
    const hop = table[pid];
    return hop ? { uids: [UID, UID, UID, UID], start: START, ...hop } : null;
  });
  return proveCrossPlaneHolder({
    held: { holder: keyFor(A), pid: opts.pid ?? 1002, pidNs: NS, timeNs: TNS, pidStart: START },
    host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
    store: (opts.store ?? storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }])) as never,
    keyFor,
    gatewayPid: GATEWAY,
    readProcess: read,
    pidNamespace: () => NS,
    procView: () => ({ pidNs: NS, timeNs: TNS, procfsOwn: true }),
    platform: opts.platform ?? 'linux',
    uid: UID,
  } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]) as Promise<{ verdict: string; why?: string }>;
}

const direct: Record<number, Hop> = { 1002: { ppid: GATEWAY, argv: claudeArgv('--session-id', A) } };

describe('#854 r3 B2 — the store listing is a validated snapshot that re-checks the caller\'s own row', () => {
  it('control: the caller\'s row in the listing passes the same checks: same', async () => {
    await expect(prove(direct)).resolves.toMatchObject({ verdict: 'same' });
  });

  const callerRows: Array<[string, unknown]> = [
    ['changed incarnation (a reset between the reads)', { ...liveEntry(A), sessionId: 'a-newer-session-id' }],
    ['became pending-fork between the reads', liveEntry(A, { cliSessionBindings: { 'claude-cli': { sessionId: A, forkNextResume: true } } })],
    ['names the holder only in the legacy historical field', { sessionId: SID, claudeCliSessionId: A }],
    ['names the holder only in cliSessionIds, its current binding gone', { sessionId: SID, cliSessionIds: { 'claude-cli': A } }],
    ['current binding names another id, the holder only historically', { ...liveEntry(B), claudeCliSessionId: A }],
  ];
  for (const [what, entry] of callerRows) {
    it(`the caller's own row ${what}: unproven`, async () => {
      const store = storeOf(liveEntry(A), [{ sessionKey: SK, entry }]);
      await expect(prove(direct, { store })).resolves.toMatchObject({ verdict: 'unproven' });
    });
  }

  it('the caller\'s row appears twice in one listing: unproven (inconclusive)', async () => {
    const store = storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }, { sessionKey: SK, entry: liveEntry(A) }]);
    await expect(prove(direct, { store })).resolves.toMatchObject({ verdict: 'unproven' });
  });

  const malformedPeers: Array<[string, unknown]> = [
    ['no entry at all', { sessionKey: 'agent:main:peer' }],
    ['an entry with no session id', { sessionKey: 'agent:main:peer', entry: { cliSessionBindings: {} } }],
    ['bindings that are not an object', { sessionKey: 'agent:main:peer', entry: { sessionId: 'p', cliSessionBindings: 'garbage' } }],
    ['a binding whose id is not a string', { sessionKey: 'agent:main:peer', entry: { sessionId: 'p', cliSessionBindings: { 'claude-cli': { sessionId: 42 } } } }],
    ['cliSessionIds with a non-string value', { sessionKey: 'agent:main:peer', entry: { sessionId: 'p', cliSessionIds: { 'claude-cli': ['x'] } } }],
    ['an entry that is an array', { sessionKey: 'agent:main:peer', entry: [A] }],
  ];
  for (const [what, row] of malformedPeers) {
    it(`a malformed peer row (${what}) is inconclusive: unproven, not "names nothing"`, async () => {
      const store = storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }, row]);
      await expect(prove(direct, { store })).resolves.toMatchObject({ verdict: 'unproven' });
    });
  }
});

describe('#854 r3 B3 — Linux-only, lossless argv, real option tokens only', () => {
  it('on a simulated non-Linux platform the proof is unproven (today\'s refusal), even for a perfect chain', async () => {
    await expect(prove(direct, { platform: 'darwin' })).resolves.toMatchObject({ verdict: 'unproven', why: expect.stringMatching(/Linux only/) });
    await expect(prove(direct, { platform: 'freebsd' })).resolves.toMatchObject({ verdict: 'unproven' });
  });

  it('readProcessInfo off Linux reads nothing (no `ps args` whitespace split)', () => {
    expect((readProcessInfo as (pid: number, platform?: string) => unknown)(process.pid, 'darwin')).toBeNull();
    expect((readProcessInfo as (pid: number, platform?: string) => unknown)(process.pid, 'openbsd')).toBeNull();
  });

  it('a session flag after `--` is positional data, not an option: other', async () => {
    const t = { 1002: { ppid: GATEWAY, argv: claudeArgv('--', '--session-id', A) } };
    await expect(prove(t)).resolves.toEqual({ verdict: 'other' });
  });

  it('a session flag among a shell\'s `-c` positional parameters is not an option: other', async () => {
    const t = { 1002: { ppid: GATEWAY, argv: ['/bin/sh', '-c', 'exec node cli.js "$@"', 'sh', '--session-id', A] } };
    await expect(prove(t)).resolves.toEqual({ verdict: 'other' });
    const cluster = { 1002: { ppid: GATEWAY, argv: ['/bin/bash', '-ec', 'exec node cli.js "$@"', 'bash', '--session-id', A] } };
    await expect(prove(cluster)).resolves.toEqual({ verdict: 'other' });
    const scriptFile = { 1002: { ppid: GATEWAY, argv: ['/bin/sh', '/tmp/wrapper.sh', '--session-id', A] } };
    await expect(prove(scriptFile)).resolves.toEqual({ verdict: 'other' });
  });

  it('a session flag whose value is an empty argument (positions preserved) names no session: other', async () => {
    const t = { 1002: { ppid: GATEWAY, argv: claudeArgv('--session-id', '', A) } };
    await expect(prove(t)).resolves.toEqual({ verdict: 'other' });
  });

  it('control: sh -c "node cli -p --session-id A & wait" as the middle hop is not same (the script is one argument)', async () => {
    const t = {
      1002: { ppid: 1001, argv: claudeArgv('--session-id', A) },
      1001: { ppid: GATEWAY, argv: ['/bin/sh', '-c', `node cli -p --session-id ${A} & wait`] },
    };
    await expect(prove(t)).resolves.not.toMatchObject({ verdict: 'same' });
  });

  itTimeNs('real process: /proc cmdline keeps an empty argument in its position, and such a holder is not same', async () => {
    const pid = await idleChild(['-p', '--session-id', '', A], { asClaude: true });
    const info = readProcessInfo(pid) as { argv: string[] } | null;
    expect(info?.argv.slice(2)).toEqual(['-p', '--session-id', '', A]);
    const res = await proveCrossPlaneHolder({
      held: { holder: keyFor(A), pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(pid) },
      host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
      store: storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]) as never,
      keyFor,
    } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]);
    expect(res).toEqual({ verdict: 'other' });
  });

  itTimeNs('real process: sh -c "node cli -p --session-id A & wait" launched by the gateway is not same', async () => {
    // The leaf is a recognised CLI shape (`node …/claude`), so only the shell hop can refuse it.
    const script = idleScript(true);
    const sh = spawn('/bin/sh', ['-c', `"${process.execPath}" "${script}" -p --session-id ${A} & wait`], { stdio: 'ignore', detached: true });
    children.push(sh);
    const shPid = checkedPid(sh.pid);
    fixtureGroups.push(shPid);
    let leaf = 0;
    for (let i = 0; i < 200 && !leaf; i++) {
      const kids = existsSync(`/proc/${shPid}/task/${shPid}/children`)
        ? readFileSync(`/proc/${shPid}/task/${shPid}/children`, 'utf8').trim().split(/\s+/).filter(Boolean).map(Number) : [];
      if (kids.length === 1 && readFileSync(`/proc/${kids[0]}/cmdline`).includes(Buffer.from(script))) leaf = kids[0];
      else await new Promise((r) => setTimeout(r, 10));
    }
    const holder = checkedPid(leaf);
    // Cleanup is the shell's process group (fixtureGroups), which the leaf
    // belongs to — never a pid found by walking /proc (r5, Sol SF-3).
    const res = await proveCrossPlaneHolder({
      held: { holder: keyFor(A), pid: holder, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(holder) },
      host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
      store: storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]) as never,
      keyFor,
    } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]);
    expect(res).not.toMatchObject({ verdict: 'same' });
  });
});

// ── B4 ──────────────────────────────────────────────────────────────────────

const statWithStart = (pid: number, start: number) =>
  `${pid} (node) S 1 ${pid} ${pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 ${start} 0 0`;

describe('#854 r3 B4 — a start time proves death only where the comparison is sound', () => {
  // Pure: injected namespace readers and process stat; runs on every platform.
  const live = process.pid;
  const rec = { pid: live, pidNs: NS, timeNs: TNS, pidStart: 100 };
  const read = () => statWithStart(live, 999); // the live pid now shows a DIFFERENT start time
  const view = (v: Record<string, unknown>) => (() => ({ pidNs: NS, timeNs: TNS, procfsOwn: true, ...v })) as never;

  it('pure: same pid ns + same time ns + own procfs + different start → reaped (control)', () => {
    expect(holderLiveness(rec, read, view({})).alive).toBe(false);
  });

  it('pure: time-namespace mismatch keeps the old isHolderPidAlive answer (alive)', () => {
    expect(holderLiveness(rec, read, view({ timeNs: 'time:[1]' })).alive).toBe(true);
    expect(holderLiveness(rec, read, view({ timeNs: null })).alive).toBe(true);
    expect(holderLiveness({ ...rec, timeNs: 'unknown' } as typeof rec, read, view({})).alive).toBe(true);
  });

  it('pure: a procfs that does not index the reader\'s pid namespace keeps the old answer (alive)', () => {
    expect(holderLiveness(rec, read, view({ procfsOwn: false })).alive).toBe(true);
  });

  it('pure: a record whose pid namespace is the unknown marker binds (foreign), whatever the local pid shows', () => {
    const r = holderLiveness({ ...rec, pidNs: 'unknown' }, read, view({}));
    expect(r.alive).toBeUndefined();
    expect(r.foreignNs).toBe(true);
  });

  itLinux('store: a record from another time namespace is not reaped by a start-time mismatch', () => {
    writeLease({ holder: keyFor('live-peer'), pid: process.pid, pidNs: ownPidNs(), timeNs: 'time:[1]', pidStart: startTimeOf(process.pid) - 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('held');
    expect(record()?.holder).toBe(keyFor('live-peer'));
  });

  itTimeNs('store: when this reader\'s procfs does not index its own pid namespace, a start-time mismatch does not reap', () => {
    writeLease({ holder: keyFor('live-peer'), pid: process.pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(process.pid) - 1 });
    const realRead = fs.readFileSync;
    jest.spyOn(fs, 'readFileSync').mockImplementation(((p: fs.PathOrFileDescriptor, o?: unknown) =>
      p === '/proc/self/stat' ? `${process.pid + 100000} (node) S 1`
        : p === '/proc/self/status' ? `Name:\tnode\nNSpid:\t${process.pid + 100000}\t${process.pid}\n`
          : (realRead as (...a: unknown[]) => unknown)(p, o)) as never);
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    jest.restoreAllMocks();
    expect(gate?.decision.verdict).toBe('held');
    expect(record()?.holder).toBe(keyFor('live-peer'));
  });

  itLinux('store: a NEW writer that cannot read its namespaces marks them unknown, and its hold binds even after its pid dies', async () => {
    const pid = await idleChild();
    const realLink = fs.readlinkSync;
    jest.spyOn(fs, 'readlinkSync').mockImplementation(((p: fs.PathLike, o?: unknown) => {
      if (typeof p === 'string' && p.startsWith('/proc/self/ns/')) throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
      return (realLink as (...a: unknown[]) => unknown)(p, o);
    }) as never);
    const took = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('writer'), dir: stateDir, holderPid: pid });
    jest.restoreAllMocks();
    expect(took?.acquired).toBe(true);
    expect(record()?.pidNs).toBe('unknown');
    expect(record()?.timeNs).toBe('unknown');
    children.splice(0).forEach((c) => c.kill('SIGKILL'));
    for (let i = 0; i < 200; i++) {
      try { process.kill(pid, 0); } catch { break; }
      await new Promise((r) => setTimeout(r, 10));
    }
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('held');
    // r5 (Sol N-1): an UNKNOWN namespace is said as such, not as "different".
    expect(gate?.decision.reason).toMatch(/could not read its own pid namespace/);
    expect(gate?.decision.reason).not.toMatch(/different pid namespace/);
    expect(record()?.holder).toBe(keyFor('writer'));
  });

  const unshareTime = HAS_TIME_NS_LINK && spawnSync('unshare', ['-Ur', '--time', '--boottime', '100000', 'true']).status === 0;
  // Skipped (with this reason) where unprivileged user + time namespaces are
  // unavailable: unshare missing, kernel < 5.6, or user namespaces disabled.
  const itUnshareTime = unshareTime ? it : it.skip;

  itUnshareTime('real time namespace (unshare -Ur --time --boottime 100000): a live holder is not freed by a reader whose start times are offset', async () => {
    const holderPid = await idleChild();
    const took = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('outside'), dir: stateDir, holderPid });
    expect(took?.acquired).toBe(true);
    const reader = join(home, 'reader.mjs');
    writeFileSync(reader, `
      import { pathToFileURL } from 'node:url';
      const [dist, dir, self] = process.argv.slice(2);
      const store = await import(pathToFileURL(dist + '/defence/iron-dome/session-lease-store.js').href);
      const gate = store.evaluateToolCallLease('exec', { command: 'npm publish' }, { self, dir });
      process.stdout.write(JSON.stringify({ verdict: gate && gate.decision.verdict, acquired: gate && gate.acquired }));
    `);
    const out = spawnSync('unshare', ['-Ur', '--time', '--boottime', '100000', process.execPath, reader, DIST_ROOT, stateDir, keyFor('inside')], {
      encoding: 'utf8', env: { ...process.env, HOME: home },
    });
    expect(out.status).toBe(0);
    expect(JSON.parse(out.stdout)).toEqual({ verdict: 'held' });
    expect(record()?.holder).toBe(keyFor('outside'));
    expect(record()?.pid).toBe(holderPid);
  });
});

// ═══ fold r4 (seat r2 findings at 41a134e0) ═══════════════════════════════

/** Replace the named /proc reads, pass every other read through. */
function fakeProcReads(map: Record<string, string>): void {
  const realRead = fs.readFileSync;
  jest.spyOn(fs, 'readFileSync').mockImplementation(((p: fs.PathOrFileDescriptor, o?: unknown) =>
    typeof p === 'string' && Object.prototype.hasOwnProperty.call(map, p) ? map[p] : (realRead as (...a: unknown[]) => unknown)(p, o)) as never);
}

const statState = (pid: number, state: string, start: number) =>
  `${pid} (node) ${state} 1 ${pid} ${pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 ${start} 0 0`;

describe('#854 r4 item 1 — the strict retry is read-only, and tamper evidence survives it', () => {
  itTimeNs('a corrupt lease file during the retry is left byte-for-byte as it was', async () => {
    writeRealHold(await idleChild());
    const corrupt = '{"leases": {';
    const { gates, check } = bridgedPlane({ duringProof: () => writeFileSync(leasesFile(), corrupt) });
    const res = await check();
    expect(res).toBe(gates[0]);
    expect(readFileSync(leasesFile(), 'utf8')).toBe(corrupt);
  });

  itTimeNs('a ledger change during the proof: the retry writes nothing, and the re-entry carries ledgerChanged', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | nothing frozen |\n');
    writeRealHold(await idleChild());
    let bytes = '';
    const { check } = bridgedPlane({
      duringProof: () => {
        writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | edited during the proof |\n');
        bytes = readFileSync(leasesFile(), 'utf8');
      },
    });
    const res = await check() as (Gate & { ledgerChanged?: unknown });
    expect(res?.decision.verdict).toBe('allow');
    expect(res?.crossPlaneReentered).toBe(true);
    expect(res?.ledgerChanged).toBeTruthy();
    expect(readFileSync(leasesFile(), 'utf8')).toBe(bytes);
  });

  itTimeNs('ledger edited before the call, then a proven re-entry: the result still carries ledgerChanged (probe-ledger shape)', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | nothing frozen |\n');
    writeRealHold(await idleChild());
    // Baseline the stored ledger hash, as any earlier scoped call would.
    evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('baseline'), dir: stateDir });
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | edited by someone |\n');
    const { gates, check } = bridgedPlane();
    const res = await check() as (Gate & { ledgerChanged?: unknown });
    expect((gates[0] as { ledgerChanged?: unknown }).ledgerChanged).toBeTruthy();
    expect(res?.decision.verdict).toBe('allow');
    expect(res?.crossPlaneReentered).toBe(true);
    expect(res?.ledgerChanged).toBeTruthy();
  });
});

describe('#854 r4 item 2a — a returned binding object must name its session', () => {
  const peers: Array<[string, unknown]> = [
    ['no sessionId', { sessionId: 'p', cliSessionBindings: { 'codex-cli': { forkNextResume: true } } }],
    ['a blank sessionId', { sessionId: 'p', cliSessionBindings: { 'claude-cli': { sessionId: '  ' } } }],
  ];
  for (const [what, entry] of peers) {
    it(`a peer row whose binding object has ${what} is inconclusive: unproven, not "names nothing"`, async () => {
      const store = storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }, { sessionKey: 'agent:main:peer', entry }]);
      await expect(prove(direct, { store })).resolves.toMatchObject({ verdict: 'unproven' });
    });
  }
});

describe('#854 r4 item 2b — what the listing cannot prove', () => {
  /**
   * OpenClaw 2026.12.2: `listSessionEntriesAsync` reaches the session SQLite
   * listing (`loadSessionEntrySnapshot` keeps the key of a row that fails to
   * decode but not the row; `iterateSessionEntriesForListing` then skips it),
   * and no API reachable from `api.runtime` reports skipped rows, decode
   * failures or a row count to compare with. So a peer row the host cannot
   * decode is simply absent from the listing, and uniqueness is "among the
   * rows actually returned". This pins that limit: it is NOT a guarantee.
   */
  it('known limit: listing cannot prove completeness (OpenClaw 2026.12.2)', async () => {
    // The listing the host returns when a peer naming A failed to decode: the peer is just not there.
    const store = storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]);
    await expect(prove(direct, { store })).resolves.toMatchObject({ verdict: 'same' });
  });
});

describe('#854 r4 item 3 — the procfs view is authenticated by namespace identity', () => {
  itLinux('NSpid with two entries (procfs of an ancestor namespace) is not our view, even when the pid NUMBERS coincide', async () => {
    const { procfsIndexesOwnPidNs } = await import('../defence/iron-dome/session-lease-store.js');
    fakeProcReads({
      '/proc/self/stat': `${process.pid} (node) S 1`,
      '/proc/self/status': `Name:\tnode\nNSpid:\t${process.pid}\t${process.pid}\n`,
    });
    expect(procfsIndexesOwnPidNs()).toBe(false);
  });

  itLinux('NSpid with one entry but a different number is not our view', async () => {
    const { procfsIndexesOwnPidNs } = await import('../defence/iron-dome/session-lease-store.js');
    fakeProcReads({
      '/proc/self/stat': `${process.pid} (node) S 1`,
      '/proc/self/status': `Name:\tnode\nNSpid:\t${process.pid + 7}\n`,
    });
    expect(procfsIndexesOwnPidNs()).toBe(false);
  });

  itLinux('control: NSpid with exactly our pid is our view', async () => {
    const { procfsIndexesOwnPidNs } = await import('../defence/iron-dome/session-lease-store.js');
    expect(procfsIndexesOwnPidNs()).toBe(true);
  });

  itTimeNs('a spurious Z from an UNAUTHENTICATED view does not free a live holder (signal says alive)', async () => {
    const pid = await idleChild();
    writeLease({ holder: keyFor('live-peer'), pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(pid) });
    fakeProcReads({
      '/proc/self/stat': `${process.pid + 100000} (node) S 1`,
      '/proc/self/status': `Name:\tnode\nNSpid:\t${process.pid + 100000}\t${process.pid}\n`,
      [`/proc/${pid}/stat`]: statState(pid, 'Z', startTimeOf(pid)),
    });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    jest.restoreAllMocks();
    expect(gate?.decision.verdict).toBe('held');
    expect(record()?.holder).toBe(keyFor('live-peer'));
  });

  itTimeNs('an unauthenticated view still frees a CRASHED holder in our pid namespace (ESRCH; #438/#553 guard)', () => {
    writeLease({ holder: keyFor('crashed'), pid: deadPid(), pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: 1 });
    fakeProcReads({ '/proc/self/status': `Name:\tnode\nNSpid:\t${process.pid + 100000}\t${process.pid}\n` });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('next'), dir: stateDir });
    jest.restoreAllMocks();
    expect(gate?.decision.verdict).toBe('allow');
    expect(record()?.holder).toBe(keyFor('next'));
  });

  itTimeNs('an authenticated view frees a real crashed holder (#438/#553 guard)', () => {
    writeLease({ holder: keyFor('crashed'), pid: deadPid(), pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('next'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('allow');
    expect(record()?.holder).toBe(keyFor('next'));
  });

  itLinux('a kernel without time namespaces (ns/time ENOENT, ns/pid readable) records `none`, and two `none` start times compare', async () => {
    const pid = await idleChild();
    const realLink = fs.readlinkSync;
    jest.spyOn(fs, 'readlinkSync').mockImplementation(((p: fs.PathLike, o?: unknown) => {
      if (p === '/proc/self/ns/time') throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
      return (realLink as (...a: unknown[]) => unknown)(p, o);
    }) as never);
    const took = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('writer'), dir: stateDir, holderPid: pid });
    expect(took?.acquired).toBe(true);
    expect(record()?.timeNs).toBe('none');
    // Same kernel, same marker: a start-time mismatch on a live pid now proves reuse.
    patchRecord((r) => { r.pidStart = (r.pidStart as number) - 1; });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('next'), dir: stateDir });
    jest.restoreAllMocks();
    expect(gate?.decision.verdict).toBe('allow');
    expect(record()?.holder).toBe(keyFor('next'));
  });
});

describe('#854 r4 item 4 — only recognised Claude CLI launch shapes name a session', () => {
  const shapes: Array<[string, string[]]> = [
    ['python3 -c', ['python3', '-c', 'import os,sys; os.execvp("claude", sys.argv)', '--session-id', A]],
    ['perl -e', ['perl', '-e', 'exec @ARGV', '--session-id', A]],
    ['a -sh login shell with -c', ['-sh', '-c', 'exec claude "$@"', '--session-id', A]],
    ['node -e', ['node', '-e', 'setInterval(() => {}, 1e9)', '--session-id', A]],
    ['node with interpreter options before the CLI', ['node', '--require', 'x', '/usr/bin/claude', '--session-id', A]],
    ['node running some other script', ['node', '/opt/tools/wrapper.js', '--session-id', A]],
    ['ruby -e', ['ruby', '-e', 'exec(*ARGV)', '--session-id', A]],
  ];
  for (const [what, argv] of shapes) {
    it(`a holder hop that is ${what}: other`, async () => {
      await expect(prove({ 1002: { ppid: GATEWAY, argv } })).resolves.toEqual({ verdict: 'other' });
    });
    it(`a middle hop that is ${what}: other`, async () => {
      const t = { 1002: { ppid: 1001, argv: claudeArgv('--session-id', A) }, 1001: { ppid: GATEWAY, argv } };
      await expect(prove(t)).resolves.toEqual({ verdict: 'other' });
    });
  }

  it('a session flag after an option this parser does not know is ambiguous: other', async () => {
    await expect(prove({ 1002: { ppid: GATEWAY, argv: claudeArgv('--frobnicate', '--session-id', A) } })).resolves.toEqual({ verdict: 'other' });
  });

  it('a session flag consumed as another option\'s value is data: other', async () => {
    await expect(prove({ 1002: { ppid: GATEWAY, argv: claudeArgv('--model', '--session-id', A) } })).resolves.toEqual({ verdict: 'other' });
    await expect(prove({ 1002: { ppid: GATEWAY, argv: claudeArgv('--allowedTools', 'Read', '--session-id', A) } })).resolves.toMatchObject({ verdict: 'same' });
  });

  it('controls: the native CLI and the backend\'s own default args prove', async () => {
    await expect(prove({ 1002: { ppid: GATEWAY, argv: ['claude', '-p', '--session-id', A] } })).resolves.toMatchObject({ verdict: 'same' });
    const backend = ['/usr/local/bin/claude', '-p', '--output-format', 'stream-json', '--include-partial-messages', '--verbose',
      '--setting-sources', 'user', '--allowedTools', 'mcp__openclaw__*', '--disallowedTools', 'ScheduleWakeup,CronCreate',
      '--model', 'opus', '--append-system-prompt-file', '/tmp/p.md', '--resume', A];
    await expect(prove({ 1002: { ppid: GATEWAY, argv: backend } })).resolves.toMatchObject({ verdict: 'same' });
  });

  function rereadTable(second: Partial<Record<number, Hop>>) {
    const first: Record<number, Hop> = {
      1002: { ppid: 1001, argv: claudeArgv('--session-id', A) },
      1001: { ppid: GATEWAY, argv: ['node', '/usr/bin/claude', '-p', '--session-id', A] },
    };
    const seen = new Map<number, number>();
    const read = (pid: number) => {
      const n = (seen.get(pid) ?? 0) + 1;
      seen.set(pid, n);
      const hop = n > 1 && second[pid] ? second[pid] : first[pid];
      return hop ? { uids: [UID, UID, UID, UID], start: START, ...hop } : null;
    };
    return { first, read };
  }

  // r5 (Opus N-5): evidence that changed under the proof settles nothing —
  // unproven (still refused), not `other` (r4 expected `other` here).
  const PATH_CHANGED = { verdict: 'unproven', why: "the holder's launch path changed while it was being checked" };

  it('a hop whose argv changes between the first read and the post-store revalidation: unproven (refused)', async () => {
    const { first, read } = rereadTable({ 1001: { ppid: GATEWAY, argv: ['node', '/usr/bin/claude', '-p', '--session-id', B] } });
    await expect(prove(first, { read })).resolves.toEqual(PATH_CHANGED);
  });

  it('a hop whose parent link changes between the reads: unproven (refused)', async () => {
    const { first, read } = rereadTable({ 1001: { ppid: 4242, argv: ['node', '/usr/bin/claude', '-p', '--session-id', A] } });
    await expect(prove(first, { read })).resolves.toEqual(PATH_CHANGED);
  });

  it('a hop that is gone on re-read: unproven (refused)', async () => {
    const first: Record<number, Hop> = {
      1002: { ppid: 1001, argv: claudeArgv('--session-id', A) },
      1001: { ppid: GATEWAY, argv: ['node', '/usr/bin/claude', '-p', '--session-id', A] },
    };
    let reads = 0;
    const read = (pid: number) => {
      if (pid === 1001 && ++reads > 1) return null;
      const hop = first[pid];
      return hop ? { uids: [UID, UID, UID, UID], start: START, ...hop } : null;
    };
    await expect(prove(first, { read })).resolves.toEqual(PATH_CHANGED);
  });

  it('control: an unchanged launch path on re-read proves', async () => {
    const { first, read } = rereadTable({});
    await expect(prove(first, { read })).resolves.toMatchObject({ verdict: 'same' });
  });
});

describe('#854 r4 item 6 — honest reasons', () => {
  it('a caller entry bound only through the legacy cliSessionIds mirror says so, not "stale or pending"', async () => {
    const legacy = { sessionId: SID, cliSessionIds: { 'claude-cli': A } };
    const res = await prove(direct, { store: storeOf(legacy, [{ sessionKey: SK, entry: legacy }]) });
    expect(res).toMatchObject({ verdict: 'unproven' });
    // r6 (Sol N-1): the field shape proves the structured binding is absent,
    // not which version wrote the row (r4 matched /older OpenClaw/).
    expect(res.why).toMatch(/only in a legacy field, without the structured binding/);
    expect(res.why).not.toMatch(/stale or pending/);
  });
});

// ── fold r5 (seat r3 findings at bbfeb1c9) ──────────────────────────────────

/**
 * The Claude CLI argv OpenClaw 2026.12.2's claude-cli backend spawns, copied
 * VERBATIM from a run of the dist's own pipeline (session id, model and paths
 * are the only substituted values):
 *   - SUPERVISOR: buildCliArgs (helpers-4MjKwfUw.mjs) over CLAUDE_CLI_DEFAULT_ARGS
 *     / resumeArgs (cli-backend-Dh_PQEWd.mjs) after injectClaudeMcpConfigArgs
 *     (prompt-context-DfvD6HAr.mjs), the skills `--plugin-dir`
 *     (prepare.runtime-XGO0kFGL.mjs) and resolveClaudeCliExecutionArgs
 *     (cli-shared-ClMkET7D.mjs: hostOwnedTools exec -> `Bash` denied; effort;
 *     fast mode; restricted tool availability; exclude-dynamic sections);
 *   - TRANSPORT (the plugin agent-turn path): that argv through the dist's own
 *     prepareClaudeCliTransportArgs (cli-runtime-args-Le1WFBBw.mjs), executed.
 */
const GEN_ID = A;
const GEN_MCP = '/tmp/openclaw-cli-mcp-Ab12Cd/mcp.json';
const GEN_SP = '/home/u/.openclaw/agents/main/cli/system-prompt-3f2a.md';
const GEN_DENY = 'ScheduleWakeup,CronCreate,CronList,Bash(run_in_background:true),Monitor,Bash';
const GEN_SETTINGS = '{"disableAllHooks":true,"enabledPlugins":{},"autoMemoryEnabled":false,"claudeMdExcludes":["**/CLAUDE.md","**/CLAUDE.local.md","**/.claude/rules/**"]}';
const GENERATED: Array<[string, string[]]> = [
  ['supervisor, new session', ['-p', '--output-format', 'stream-json', '--include-partial-messages', '--verbose', '--setting-sources', 'user',
    '--allowedTools', 'mcp__openclaw__*', '--strict-mcp-config', '--mcp-config', GEN_MCP, '--disallowedTools', GEN_DENY,
    '--model', 'claude-sonnet-5-5', '--append-system-prompt-file', GEN_SP, '--session-id', GEN_ID]],
  ['transport, new session', ['--strict-mcp-config', '--mcp-config', GEN_MCP, '--disallowedTools', GEN_DENY, '--print', '--input-format',
    'stream-json', '--output-format', 'stream-json', '--verbose', '--include-partial-messages', '--replay-user-messages',
    '--permission-prompt-tool', 'stdio', '--permission-mode', 'default', '--setting-sources', 'user', '--model', 'claude-sonnet-5-5',
    '--allowedTools', 'mcp__openclaw__*', '--session-id', GEN_ID]],
  ['supervisor, resume + effort + fast + skills + exclude-dynamic', ['-p', '--output-format', 'stream-json', '--include-partial-messages',
    '--verbose', '--setting-sources', 'user', '--allowedTools', 'mcp__openclaw__*', '--resume', GEN_ID, '--strict-mcp-config',
    '--mcp-config', GEN_MCP, '--plugin-dir', '/tmp/openclaw-claude-skills-Zz9/plugin', '--disallowedTools', GEN_DENY, '--effort', 'high',
    '--fast-mode', 'on', '--exclude-dynamic-system-prompt-sections', '--model', 'claude-sonnet-5-5', '--append-system-prompt-file', GEN_SP]],
  ['transport, resume + effort + fast + skills', ['--strict-mcp-config', '--mcp-config', GEN_MCP, '--plugin-dir',
    '/tmp/openclaw-claude-skills-Zz9/plugin', '--disallowedTools', GEN_DENY, '--effort', 'high', '--fast-mode', 'on', '--print',
    '--input-format', 'stream-json', '--output-format', 'stream-json', '--verbose', '--include-partial-messages', '--replay-user-messages',
    '--permission-prompt-tool', 'stdio', '--permission-mode', 'default', '--setting-sources', 'user', '--model', 'claude-sonnet-5-5',
    '--allowedTools', 'mcp__openclaw__*', '--resume', GEN_ID]],
  ['supervisor, new session, restricted tools', ['-p', '--output-format', 'stream-json', '--include-partial-messages', '--verbose',
    '--mcp-config', GEN_MCP, '--setting-sources', '', '--settings', GEN_SETTINGS, '--disable-slash-commands', '--no-chrome',
    '--strict-mcp-config', '--tools', 'Read,Grep,ToolSearch', '--allowedTools', 'mcp__openclaw__message,mcp__openclaw__skill_library',
    '--disallowedTools', 'Bash,Bash(run_in_background:true),CronCreate,CronList,Monitor,ScheduleWakeup', '--model', 'claude-sonnet-5-5',
    '--append-system-prompt-file', GEN_SP, '--session-id', GEN_ID]],
  ['transport, new session, restricted tools', ['--mcp-config', GEN_MCP, '--settings', GEN_SETTINGS, '--disable-slash-commands',
    '--no-chrome', '--strict-mcp-config', '--disallowedTools', 'Bash,Bash(run_in_background:true),CronCreate,CronList,Monitor,ScheduleWakeup',
    '--print', '--input-format', 'stream-json', '--output-format', 'stream-json', '--verbose', '--include-partial-messages',
    '--replay-user-messages', '--permission-prompt-tool', 'stdio', '--permission-mode', 'default', '--setting-sources', '',
    '--model', 'claude-sonnet-5-5', '--tools', 'Read,Grep,ToolSearch', '--allowedTools', 'mcp__openclaw__message,mcp__openclaw__skill_library',
    '--session-id', GEN_ID]],
];
const cliArgv = (args: string[]) => ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js', ...args];

describe('#854 r5 item 1 — the hop\'s WHOLE argv must be the backend\'s generated grammar (Sol B-1)', () => {
  const refused: Array<[string, string[]]> = [
    ['an unknown option before the session flag, NOT adjacent to it', ['--frobnicate', '--verbose', '--session-id', A]],
    ['an unknown option before the session flag, separated by a value option', ['--frobnicate', '--model', 'x', '--session-id', A]],
    ['an unknown option directly AFTER the session flag', ['--session-id', A, '--frobnicate']],
    ['an unknown option after the session flag, not adjacent', ['--session-id', A, '--verbose', '--frobnicate']],
    ['an unknown inline option `--x=y`', ['--frobnicate=1', '--session-id', A]],
    ['an unknown inline option after the session flag', ['--session-id', A, '--x=y']],
    ['a flag given an inline value', ['--verbose=1', '--session-id', A]],
    ['a stray positional token after the session flag', ['--session-id', A, 'hello']],
    ['a stray positional token before the session flag', ['hello', '--session-id', A]],
    ['`--` after the session flag', ['--session-id', A, '--']],
    ['a value option with its value missing at the end', ['--session-id', A, '--model']],
    ['two session options naming the one id', ['--resume', A, `--session-id=${A}`]],
    ['the same session option twice', ['--session-id', A, '--session-id', A]],
    ['a short-option cluster', ['-pr', A]],
  ];
  for (const [what, args] of refused) {
    it(`${what}: other`, async () => {
      await expect(prove({ 1002: { ppid: GATEWAY, argv: cliArgv(['-p', ...args]) } })).resolves.toEqual({ verdict: 'other' });
    });
  }

  it('the same refusal on the middle (shim) hop of a two-hop path', async () => {
    const t = {
      1002: { ppid: 1001, argv: claudeArgv('--session-id', A) },
      1001: { ppid: GATEWAY, argv: ['node', '/usr/bin/claude', '-p', '--session-id', A, '--frobnicate'] },
    };
    await expect(prove(t)).resolves.toEqual({ verdict: 'other' });
  });

  it('controls: `--tools` and a variadic `--mcp-config a b` are accepted as generated; inline values for value options', async () => {
    await expect(prove({ 1002: { ppid: GATEWAY, argv: cliArgv(['--tools', 'Read,Grep', '--mcp-config', '/a.json', '/b.json', '--session-id', A]) } }))
      .resolves.toMatchObject({ verdict: 'same' });
    await expect(prove({ 1002: { ppid: GATEWAY, argv: cliArgv(['-p', '--permission-mode=default', '--setting-sources=user', `--session-id=${A}`]) } }))
      .resolves.toMatchObject({ verdict: 'same' });
  });

  for (const [what, args] of GENERATED) {
    it(`control: the REAL generated argv (${what}) proves, natively and through node`, async () => {
      await expect(prove({ 1002: { ppid: GATEWAY, argv: ['/usr/local/bin/claude', ...args] } })).resolves.toMatchObject({ verdict: 'same' });
      await expect(prove({ 1002: { ppid: GATEWAY, argv: cliArgv(args) } })).resolves.toMatchObject({ verdict: 'same' });
    });
  }

  it('the generated transport argv with ONE unknown option appended anywhere is refused', async () => {
    const [, transport] = GENERATED[1];
    for (let at = 0; at <= transport.length; at++) {
      // Only at option boundaries (never splitting an option from its value).
      if (at > 0 && at < transport.length && !transport[at].startsWith('-')) continue;
      const argv = [...transport.slice(0, at), '--bare', ...transport.slice(at)];
      await expect(prove({ 1002: { ppid: GATEWAY, argv: cliArgv(argv) } })).resolves.toEqual({ verdict: 'other' });
    }
  });

  itTimeNs('real process: the generated restricted transport argv (an EMPTY `--setting-sources` value) read from /proc proves', async () => {
    const [, args] = GENERATED[5];
    const holder = await idleChild(args, { asClaude: true });
    const res = await proveCrossPlaneHolder({
      held: { holder: keyFor(A), pid: holder, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(holder) },
      host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
      store: storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]) as never,
      keyFor,
    } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]);
    expect(res).toMatchObject({ verdict: 'same' });
  });
});

describe('#854 r5 item 2 — a hold recorded WITHOUT reapable pid evidence binds until it expires (Sol SF-1, Opus N-6)', () => {
  itLinux('holderPidUnverified: the record carries the `unverified` marker and no start time', async () => {
    const pid = await idleChild();
    const took = evaluateToolCallLease('exec', { command: COMMAND },
      { self: keyFor('hook'), dir: stateDir, holderPid: pid, holderPidUnverified: true } as never);
    expect(took?.acquired).toBe(true);
    expect(record()?.pidNs).toBe('unverified');
    expect(record()?.timeNs).toBe('unverified');
    expect(record()?.pidStart).toBeUndefined();
  });

  itLinux('such a hold is NOT freed when its recorded pid dies, and the refusal says why', async () => {
    const pid = await idleChild();
    evaluateToolCallLease('exec', { command: COMMAND },
      { self: keyFor('hook'), dir: stateDir, holderPid: pid, holderPidUnverified: true } as never);
    for (const g of fixtureGroups.splice(0)) { try { process.kill(-g, 'SIGKILL'); } catch { /* gone */ } }
    for (let i = 0; i < 200; i++) {
      try { process.kill(pid, 0); } catch { break; }
      await new Promise((r) => setTimeout(r, 10));
    }
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/could not identify its long-lived holder process/);
    expect(gate?.decision.reason).toMatch(/binds until it expires/);
    expect(record()?.holder).toBe(keyFor('hook'));
  });

  itLinux('the same holder still re-enters its own unverified hold (identity is the holder string)', async () => {
    const pid = await idleChild();
    evaluateToolCallLease('exec', { command: COMMAND },
      { self: keyFor('hook'), dir: stateDir, holderPid: pid, holderPidUnverified: true } as never);
    const again = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('hook'), dir: stateDir });
    expect(again?.decision.verdict).toBe('allow');
  });

  it('the cross-plane proof is unproven for such a hold, and names why', async () => {
    const res = await proveCrossPlaneHolder({
      held: { holder: keyFor(A), pid: 1002, pidNs: 'unverified', timeNs: 'unverified' },
      host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
      store: storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]) as never,
      keyFor,
      gatewayPid: GATEWAY,
      readProcess: (pid: number) => (direct[pid] ? { uids: [UID, UID, UID, UID], start: START, ...direct[pid] } : null),
      procView: () => ({ pidNs: NS, timeNs: TNS, procfsOwn: true }),
      platform: 'linux',
      uid: UID,
    } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]);
    expect(res).toEqual({ verdict: 'unproven', why: "the hold's writer could not identify its long-lived holder process" });
  });
});

describe('#854 r5 item 5 — honest namespace wording (Sol N-1) and one tamper-evidence span (Opus N-4)', () => {
  itLinux('a record whose WRITER could not read its pid namespace says so, not "different"', () => {
    writeLease({ holder: keyFor('writer'), pid: process.pid, pidNs: 'unknown', timeNs: 'unknown' });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/The process that took it could not read its own pid namespace/);
    expect(gate?.decision.reason).not.toMatch(/different pid namespace/);
  });

  itLinux('a READER that cannot read its own pid namespace says so, not "different"', () => {
    writeLease({ holder: keyFor('writer'), pid: process.pid, pidNs: ownPidNs(), timeNs: ownTimeNs() });
    const realLink = fs.readlinkSync;
    jest.spyOn(fs, 'readlinkSync').mockImplementation(((p: fs.PathLike, o?: unknown) => {
      if (p === '/proc/self/ns/pid') throw Object.assign(new Error('EACCES'), { code: 'EACCES' });
      return (realLink as (...a: unknown[]) => unknown)(p, o);
    }) as never);
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    jest.restoreAllMocks();
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/This process cannot read its own pid namespace/);
    expect(gate?.decision.reason).not.toMatch(/different pid namespace/);
  });

  itLinux('control: a confirmed different pid namespace still says "different pid namespace"', () => {
    writeLease({ holder: keyFor('writer'), pid: process.pid, pidNs: 'pid:[1]', timeNs: 'time:[1]' });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.reason).toMatch(/different pid namespace/);
  });

  itTimeNs('the ledger changes twice (before the call AND during the proof): one span from the first old hash to the last new one', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v0 |\n');
    writeRealHold(await idleChild());
    evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('baseline'), dir: stateDir });
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v1 |\n');
    const { gates, check } = bridgedPlane({
      duringProof: () => writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v2 |\n'),
    });
    const res = await check() as (Gate & { ledgerChanged?: { fromHash: string; toHash: string } });
    const first = (gates[0] as { ledgerChanged?: { fromHash: string; toHash: string } }).ledgerChanged;
    const second = (gates[1] as { ledgerChanged?: { fromHash: string; toHash: string } }).ledgerChanged;
    expect(first).toBeTruthy();
    expect(second).toBeTruthy();
    expect(second?.fromHash).toBe(first?.toHash);
    expect(res?.decision.verdict).toBe('allow');
    // r6 (Sol N-3): the hash in between is kept too (r5 expected only from/to).
    expect(res?.ledgerChanged).toEqual({ fromHash: first?.fromHash, viaHash: first?.toHash, toHash: second?.toHash });
  });

  itTimeNs('the same span travels with the ORIGINAL refusal when the retry fails', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v0 |\n');
    writeRealHold(await idleChild());
    evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('baseline'), dir: stateDir });
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v1 |\n');
    const { gates, check } = bridgedPlane({
      duringProof: () => {
        writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v2 |\n');
        patchRecord((r) => { r.token = 'tok-replacement'; });
      },
    });
    const res = await check() as (Gate & { ledgerChanged?: { fromHash: string; toHash: string } });
    const first = (gates[0] as { ledgerChanged?: { fromHash: string; toHash: string } }).ledgerChanged;
    const second = (gates[1] as { ledgerChanged?: { fromHash: string; toHash: string } }).ledgerChanged;
    expect(res?.decision.verdict).toBe('held');
    expect(res?.decision.reason).toBe((gates[0] as Gate)?.decision.reason);
    expect(res?.ledgerChanged).toEqual({ fromHash: first?.fromHash, viaHash: first?.toHash, toHash: second?.toHash });
  });
});

// ── fold r6 (seat r4 findings at 9f72e8df) ──────────────────────────────────

describe('#854 r6 item 2 — an unverified hold persists NO pid (Sol SF-1)', () => {
  itLinux('holderPidUnverified: the record has pid null (the caller\'s holderPid is not written), the marker, no start time', async () => {
    const pid = await idleChild();
    evaluateToolCallLease('exec', { command: COMMAND },
      { self: keyFor('hook'), dir: stateDir, holderPid: pid, holderPidUnverified: true } as never);
    const rec = record();
    expect(rec?.pidNs).toBe('unverified');
    expect(rec?.pidStart).toBeUndefined();
    expect(rec?.pid).toBeNull();
  });

  itLinux('the refusal for such a hold names no pid', () => {
    evaluateToolCallLease('exec', { command: COMMAND },
      { self: keyFor('hook'), dir: stateDir, holderPid: process.pid, holderPidUnverified: true } as never);
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/could not identify its long-lived holder process/);
    expect(gate?.decision.reason).not.toMatch(/pid \d/);
  });

  it('the cross-plane proof keeps the specific reason for a pid-less unverified hold (marker before the absent-pid check)', async () => {
    const res = await proveCrossPlaneHolder({
      held: { holder: keyFor(A), pid: null, pidNs: 'unverified', timeNs: 'unverified' },
      host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
      store: storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]) as never,
      keyFor,
      gatewayPid: GATEWAY,
      readProcess: () => null,
      pidNamespace: () => NS,
      procView: () => ({ pidNs: NS, timeNs: TNS, procfsOwn: true }),
      platform: 'linux',
      uid: UID,
    } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]);
    expect(res).toEqual({ verdict: 'unproven', why: "the hold's writer could not identify its long-lived holder process" });
  });

  it('control: a pid-less hold WITHOUT the marker is still not a CLI child (other)', async () => {
    const res = await proveCrossPlaneHolder({
      held: { holder: keyFor(A), pid: null, pidNs: NS, timeNs: TNS },
      host: { sessionId: SID, sessionKey: SK, agentId: AGENT },
      store: storeOf(liveEntry(A), [{ sessionKey: SK, entry: liveEntry(A) }]) as never,
      keyFor,
      gatewayPid: GATEWAY,
      readProcess: () => null,
      pidNamespace: () => NS,
      procView: () => ({ pidNs: NS, timeNs: TNS, procfsOwn: true }),
      platform: 'linux',
      uid: UID,
    } as unknown as Parameters<typeof proveCrossPlaneHolder>[0]);
    expect(res).toEqual({ verdict: 'other' });
  });
});

describe('#854 r6 item 3 — the plugin refusal for an unverified hold promises no early clearing (Sol N-2)', () => {
  const unprovenFor = (why: string) => async () => ({ verdict: 'unproven', why });

  itLinux('unverified: "binds until the hold expires", not "clears when that run ends"; no pid printed', async () => {
    evaluateToolCallLease('exec', { command: COMMAND },
      { self: keyFor(A), dir: stateDir, holderPidUnverified: true } as never);
    const { check } = bridgedPlane({ prove: unprovenFor("the hold's writer could not identify its long-lived holder process") });
    const res = await check();
    expect(res?.decision.verdict).toBe('unknown');
    expect(res?.decision.reason).toMatch(/binds until the hold expires/);
    expect(res?.decision.reason).not.toMatch(/clears when that run ends/);
    expect(res?.decision.reason).not.toMatch(/pid \d/);
  });

  itTimeNs('control: an ordinary unproven hold keeps "clears when that run ends or the hold expires"', async () => {
    writeRealHold(await idleChild());
    const { check } = bridgedPlane({ prove: unprovenFor('the host session store could not be read') });
    const res = await check();
    expect(res?.decision.verdict).toBe('unknown');
    expect(res?.decision.reason).toMatch(/clears when that run ends or the hold expires/);
  });
});

describe('#854 r6 item 4 — a ledger round trip keeps its real transitions (Sol N-3)', () => {
  itTimeNs('v0 -> v1 before the call, v1 -> v0 during the proof: the trail shows v0 -> v1 -> v0, not v0 -> v0', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v0 |\n');
    writeRealHold(await idleChild());
    evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('baseline'), dir: stateDir });
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v1 |\n');
    const { gates, check } = bridgedPlane({
      duringProof: () => writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | v0 |\n'),
    });
    const res = await check() as (Gate & { ledgerChanged?: { fromHash: string; viaHash?: string; toHash: string } });
    const first = (gates[0] as { ledgerChanged?: { fromHash: string; toHash: string } }).ledgerChanged;
    expect(first).toBeTruthy();
    expect(res?.decision.verdict).toBe('allow');
    // A real transition survives the round trip: from === to, so the hash in
    // between must be there and differ.
    expect(res?.ledgerChanged?.fromHash).toBe(res?.ledgerChanged?.toHash);
    expect(res?.ledgerChanged?.viaHash).toBe(first?.toHash);
    expect(res?.ledgerChanged?.viaHash).not.toBe(res?.ledgerChanged?.fromHash);
  });
});

// ── fold r7 (seat r5 findings at 482b6367) ──────────────────────────────────

describe('#854 r7 (Sol N-1) — two ledger observations are joined only when contiguous', () => {
  type Change = { fromHash: string; viaHash?: string; toHash: string; later?: { fromHash: string; toHash: string } };
  itTimeNs('A -> B at the first gate, another gate records C, the retry sees C -> D: both observations, not A -> B -> D', async () => {
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | A |\n');
    writeRealHold(await idleChild());
    evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('baseline'), dir: stateDir });
    writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | B |\n');
    const { gates, check } = bridgedPlane({
      duringProof: () => {
        writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | C |\n');
        // An ordinary gate of another session records C as the baseline.
        evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('interleaved'), dir: stateDir });
        writeFileSync(join(stateDir, 'DECISIONS.md'), '# decisions\n| OPEN | D |\n');
      },
    });
    const res = await check() as (Gate & { ledgerChanged?: Change });
    const first = (gates[0] as { ledgerChanged?: Change }).ledgerChanged;
    const second = (gates[1] as { ledgerChanged?: Change }).ledgerChanged;
    expect(first && second).toBeTruthy();
    expect(second?.fromHash).not.toBe(first?.toHash);
    expect(res?.decision.verdict).toBe('allow');
    expect(res?.ledgerChanged).toEqual({
      fromHash: first?.fromHash, toHash: first?.toHash, later: { fromHash: second?.fromHash, toHash: second?.toHash },
    });
    expect(res?.ledgerChanged?.viaHash).toBeUndefined();
  });
});

describe('#854 r7 (Sol N-2) — an interim (r5) unverified record that carries a numeric pid never prints it', () => {
  const writeInterim = (pid: number) =>
    writeLease({ holder: keyFor(A), pid, pidNs: 'unverified', timeNs: 'unverified' });

  itLinux('store refusal: held, binds until expiry, no "pid N"; the hold handed on has no pid', async () => {
    writeInterim(await idleChild());
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir }) as
      (Gate & { held?: { pid: number | null } });
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/could not identify its long-lived holder process/);
    expect(gate?.decision.reason).not.toMatch(/pid \d/);
    expect(gate?.held?.pid).toBeNull();
  });

  itLinux('a dead interim pid is still not reaped (the marker binds), and still not printed', async () => {
    const pid = await idleChild();
    process.kill(pid, 'SIGKILL');
    await new Promise((r) => setTimeout(r, 100));
    writeInterim(pid);
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).not.toMatch(/pid \d/);
  });

  itLinux('plugin refusal: "binds until the hold expires", no "pid N"', async () => {
    writeInterim(await idleChild());
    const { check } = bridgedPlane({ prove: async () => ({ verdict: 'unproven', why: "the hold's writer could not identify its long-lived holder process" }) });
    const res = await check();
    expect(res?.decision.verdict).toBe('unknown');
    expect(res?.decision.reason).toMatch(/binds until the hold expires/);
    expect(res?.decision.reason).not.toMatch(/pid \d/);
  });

  itTimeNs('control: an ordinary hold still names its pid', async () => {
    const pid = await idleChild();
    writeRealHold(pid);
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { self: keyFor('someone-else'), dir: stateDir });
    expect(gate?.decision.reason).toMatch(new RegExp(`pid ${pid}\\b`));
  });
});
