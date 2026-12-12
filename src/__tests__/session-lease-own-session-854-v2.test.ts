import { spawn, spawnSync, type ChildProcess } from 'node:child_process';
import { createHmac } from 'node:crypto';
import {
  chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, realpathSync, rmSync, writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { createInterceptor, DEFAULT_CONFIG } from '../../plugins/openclaw/interceptor.js';
import plugin, {
  __resetConfigStateForTest, __setDefenceModuleForTest, __setRuntimeForTest, actionLeaseAdapters,
} from '../../plugins/openclaw/index.js';
import * as defence from '../defence/index.js';
import { evaluateToolCallLease } from '../defence/iron-dome/session-lease-store.js';

/**
 * #854 (v2) — the guard must not refuse its own session's lease.
 *
 * Shape (a), cross-plane with DIFFERENT ids: a Claude Code CLI launched by an
 * OpenClaw gateway reports Claude's session id to the PreToolUse hook, while
 * the gateway's plugin sees OpenClaw's own session id. The hook takes the
 * lease (holder sc-HMAC(claude id), pid = the claude child); the plugin plane
 * of the SAME OpenClaw session then sees "held by another session (sc-…, pid
 * <its own claude child>)". The fix proves the holder is this session's own
 * CLI child from HOST state only: the gateway's session store binds this
 * OpenClaw session to the Claude id, AND the holder pid was launched by this
 * gateway as that Claude session — directly, or through ONE shim — with every
 * process on the launch path naming that id and no other. Ancestry alone is
 * never identity: an agent-spawned process nested under some CLI child, or a
 * shell the gateway runs, also descends from the gateway.
 *
 * Shape (b), sandbox: (1) in a sandbox whose salt cannot be persisted, the
 * in-process plane minted a NEW salt on every call, so one session got a new
 * identity per call and its own earlier hold — pid = its own process — read
 * as a peer's; (2) the holder pid is only meaningful in its writer's pid
 * namespace, and a fresh container reuses small pids, so a dead holder's pid
 * can name a live process (often the refused worker itself).
 *
 * Every process below is REAL: the hook is the real script, the "claude"
 * child is a real process with a real command line, and the "gateway" is this
 * jest worker (the plugin runs in-process in the gateway).
 */

const HOOK_PATH = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'pre-tool-hook.mjs');
const DIST_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', 'dist');
const SALT = 'cd'.repeat(32);
const COMMAND = 'npm publish';
const AGENT = 'main';
const LINUX = process.platform === 'linux';
const itLinux = LINUX ? it : it.skip;
// Tests that hand-write a record carrying this process's time namespace need
// the `/proc/self/ns/time` link; it is missing on kernels before 5.6 (or
// without CONFIG_TIME_NS). There they are skipped, not errored.
const itTimeNs = LINUX && existsSync('/proc/self/ns/time') ? it : it.skip;

const OC_SESSION = '52bc8d3b-2aa5-42ff-a47b-83a5ee4e528c';
const OC_KEY = 'agent:main:cron:c1d068ed:run:1';
const CLAUDE_ID = '197aad1c-fc24-4a75-90dc-2c57712a7090';
const OTHER_OC_SESSION = '6f1d2c3b-0000-4000-8000-000000000002';
const OTHER_OC_KEY = 'agent:main:cron:other:run:1';
const OTHER_CLAUDE_ID = '7a7a7a7a-1111-4111-8111-111111111111';

let home: string;
let stateDir: string;
let scratch: string;
/** Direct, non-detached children (killed by their own ChildProcess handle). */
const children: ChildProcess[] = [];
/**
 * Process groups this file's fixtures lead (spawned detached): cleanup kills
 * each WHOLE group and nothing else — never a pid seen on an ancestry walk,
 * which need not belong to the fixture (a reparented leaf's new parent).
 */
const fixtureGroups: number[] = [];
const savedEnv: Record<string, string | undefined> = {};
const ENV_KEYS = ['SHIELDCORTEX_CONFIG_DIR', 'SHIELDCORTEX_SESSION_SALT'] as const;

beforeEach(() => {
  home = realpathSync(mkdtempSync(join(tmpdir(), 'sc-lease-854v2-')));
  stateDir = join(home, '.shieldcortex');
  scratch = join(home, 'scratch');
  mkdirSync(stateDir, { recursive: true });
  mkdirSync(scratch, { recursive: true });
  writeFileSync(join(stateDir, 'config.json'), JSON.stringify({ actionGuard: { enabled: true, enforce: true } }));
  for (const k of ENV_KEYS) savedEnv[k] = process.env[k];
  process.env.SHIELDCORTEX_CONFIG_DIR = stateDir;
  process.env.SHIELDCORTEX_SESSION_SALT = SALT;
});

afterEach(() => {
  for (const g of fixtureGroups.splice(0)) { try { process.kill(-checkedPid(g), 'SIGKILL'); } catch { /* gone */ } }
  for (const c of children.splice(0)) { try { c.kill('SIGKILL'); } catch { /* gone */ } }
  for (const k of ENV_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
  try { chmodSync(join(home, 'ro-home', '.shieldcortex'), 0o700); } catch { /* not used */ }
  rmSync(home, { recursive: true, force: true });
});

/**
 * A pid a fixture may track or signal: a positive integer above 1 from a
 * launch that succeeded. Tracking 0 or a negative pid would make cleanup
 * signal this test's whole process group (or every process it may signal).
 */
function checkedPid(pid: unknown): number {
  if (typeof pid !== 'number' || !Number.isInteger(pid) || pid <= 1) throw new Error(`fixture launch gave no usable pid (${String(pid)})`);
  return pid;
}

function keyFor(id: string, salt = SALT): string {
  return `sc-${createHmac('sha256', salt).update(`action-guard-session:${id}`).digest('hex').slice(0, 16)}`;
}

/**
 * A stand-in `claude` child: a real long-lived process whose command line
 * carries the session flag exactly as the gateway passes it, and which runs
 * the REAL hook as its own child (so the hook resolves THIS process as its
 * harness and records its pid). Prints the hook's result as one JSON line and
 * stays alive, like a claude child mid-turn.
 */
const FAKE_CLAUDE = `
import { spawn } from 'node:child_process';
const child = spawn(process.execPath, [process.env.FAKE_HOOK_PATH], { stdio: ['pipe', 'pipe', 'pipe'], env: process.env });
let out = '', err = '';
child.stdout.on('data', (c) => { out += c; });
child.stderr.on('data', (c) => { err += c; });
child.on('close', (code) => { process.stdout.write(JSON.stringify({ out, err, code, chain: [process.pid] }) + '\\n'); });
child.stdin.end(process.env.FAKE_HOOK_INPUT);
setInterval(() => {}, 1 << 30);
`;

function hookEnv(claudeId: string): NodeJS.ProcessEnv {
  return {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    SHIELDCORTEX_CONFIG_DIR: stateDir,
    SHIELDCORTEX_DIST_ROOT: DIST_ROOT,
    SHIELDCORTEX_SESSION_SALT: SALT,
    FAKE_HOOK_PATH: HOOK_PATH,
    FAKE_HOOK_INPUT: JSON.stringify({
      session_id: claudeId, cwd: '/tmp', permission_mode: 'default',
      tool_name: 'mcp__openclaw__exec', tool_input: { command: COMMAND },
    }),
  };
}

type HookResult = { out: string; err: string; code: number; chain?: number[] };

/**
 * A launcher hop: a real long-lived process with its OWN command line (the
 * flags the test gives it), which starts the next hop of RELAY_CHAIN and
 * relays the leaf's result line, prefixing its own pid to `chain`.
 */
const RELAY = `
import { spawn } from 'node:child_process';
const [next, ...rest] = JSON.parse(process.env.RELAY_CHAIN);
const child = spawn(next[0], next.slice(1), {
  stdio: ['ignore', 'pipe', 'inherit'], env: { ...process.env, RELAY_CHAIN: JSON.stringify(rest) },
});
let buf = '', done = false;
child.stdout.on('data', (c) => {
  buf += c;
  const nl = buf.indexOf('\\n');
  if (nl < 0 || done) return;
  done = true;
  const r = JSON.parse(buf.slice(0, nl));
  r.chain = [process.pid, ...(r.chain ?? [])];
  process.stdout.write(JSON.stringify(r) + '\\n');
});
setInterval(() => {}, 1 << 30);
`;

/**
 * The stand-ins are scripts NAMED `claude` (each in its own ESM directory),
 * run as `node <dir>/claude …` — the shape an npm `#!/usr/bin/env node`
 * `claude` has, which the launch-chain rule recognises. The shim is a claude
 * launcher in front of the claude child.
 */
function scripts(): { fake: string; relay: string } {
  const write = (dir: string, body: string) => {
    mkdirSync(join(scratch, dir), { recursive: true });
    writeFileSync(join(scratch, dir, 'package.json'), '{"type":"module"}\n');
    writeFileSync(join(scratch, dir, 'claude'), body);
    return join(scratch, dir, 'claude');
  };
  return { fake: write('cli', FAKE_CLAUDE), relay: write('shim', RELAY) };
}

/**
 * Spawn a fixture as the leader of its own process group, and track the
 * group BEFORE waiting on it, so cleanup owns everything it starts.
 */
function spawnFixture(cmd: string, args: string[], env: NodeJS.ProcessEnv): ChildProcess {
  const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'], env, detached: true });
  if (typeof child.pid === 'number' && child.pid > 1) fixtureGroups.push(child.pid);
  return child;
}

/**
 * Wait for the fixture's first stdout line, parsed. Settles exactly once:
 * a launch error, an early exit, or an unparseable line REJECTS (the test
 * fails); nothing is thrown from inside an event callback.
 */
function firstLine<T>(child: ChildProcess, what: string): Promise<T> {
  return new Promise<T>((res, reject) => {
    let buf = '';
    let settled = false;
    const settle = (fn: () => void) => { if (!settled) { settled = true; fn(); } };
    if (!child.stdout) { reject(new Error(`${what}: no stdout`)); return; }
    child.stdout.on('data', (c) => {
      buf += c.toString();
      const nl = buf.indexOf('\n');
      if (nl < 0) return;
      try {
        const parsed = JSON.parse(buf.slice(0, nl)) as T;
        settle(() => res(parsed));
      } catch (err) {
        settle(() => reject(new Error(`${what}: unreadable result line (${(err as Error).message})`)));
      }
    });
    child.on('error', (err) => settle(() => reject(err)));
    child.on('exit', (code, sig) => settle(() => reject(new Error(`${what} exited before its result (${code ?? sig})`))));
  });
}

/** argv of a fake claude hop (runs the real hook) / a launcher hop. */
const claudeHop = (...flags: string[]) => [process.execPath, scripts().fake, '-p', '--output-format', 'stream-json', ...flags];
const relayHop = (...flags: string[]) => [process.execPath, scripts().relay, ...flags];

function ppidOf(pid: number): number {
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
  return Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[1]);
}

/**
 * The gateway (this process) starts layers[0]; each layer starts the next;
 * the last runs the real hook for `claudeId`. Returns the hook's holder pid
 * (the leaf) and the leaf's real ancestry up to this process.
 */
async function launchVia(claudeId: string, layers: string[][]): Promise<{ pid: number; path: number[]; hook: HookResult }> {
  const [top, ...rest] = layers;
  const child = spawnFixture(top[0], top.slice(1), { ...hookEnv(claudeId), RELAY_CHAIN: JSON.stringify(rest) });
  const hook = await firstLine<HookResult>(child, 'launcher');
  const pid = checkedPid(hook.chain?.[hook.chain.length - 1]);
  // The leaf's real launch path, holder first, up to (not including) us.
  // Observed only; cleanup is the fixture's process group (fixtureGroups).
  const path: number[] = [];
  for (let p = pid; p !== process.pid && p > 1 && path.length < 8; p = ppidOf(p)) path.push(checkedPid(p));
  return { pid, path, hook };
}

/** The gateway launches a claude child (a direct descendant of this process). */
async function launchClaudeChild(claudeId: string, sessionArgs: string[] = ['--session-id', claudeId]): Promise<{ pid: number; hook: HookResult }> {
  const child = spawnFixture(process.execPath, [scripts().fake, '-p', '--output-format', 'stream-json', ...sessionArgs], hookEnv(claudeId));
  const hook = await firstLine<HookResult>(child, 'fake claude');
  return { pid: checkedPid(child.pid), hook };
}

/**
 * A claude for the same id that this gateway did NOT launch (reparented
 * away): a detached shell (its own process group, tracked before any wait)
 * backgrounds the fake claude and exits, so the claude is re-parented off
 * this process but stays in the fixture's group. Handshake on the shared
 * stdout pipe: the shell's `$!` line and the claude's hook-result line, in
 * either order. Settles once; the pipe closing first (the claude died before
 * its result), a launch error or an unparseable line REJECTS.
 */
function launchForeignClaude(claudeId: string): Promise<{ pid: number; hook: HookResult }> {
  const script = scripts().fake;
  const sh = spawnFixture('/bin/sh', ['-c', `"${process.execPath}" "${script}" -p --session-id ${claudeId} < /dev/null & echo $!`], hookEnv(claudeId));
  return new Promise((res, reject) => {
    let buf = '';
    let pid: number | undefined;
    let hook: HookResult | undefined;
    let settled = false;
    const settle = (fn: () => void) => { if (!settled) { settled = true; fn(); } };
    if (!sh.stdout) { reject(new Error('foreign claude: no stdout')); return; }
    sh.stdout.on('data', (c) => {
      buf += c.toString();
      for (let nl = buf.indexOf('\n'); nl >= 0; nl = buf.indexOf('\n')) {
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (/^\d+$/.test(line)) {
          try { pid = checkedPid(Number(line)); } catch (err) { settle(() => reject(err)); return; }
        } else {
          try { hook = JSON.parse(line) as HookResult; } catch (err) {
            settle(() => reject(new Error(`foreign claude: unreadable line (${(err as Error).message})`)));
            return;
          }
        }
        if (pid !== undefined && hook !== undefined) { const r = { pid, hook }; settle(() => res(r)); return; }
      }
    });
    sh.stdout.on('end', () => settle(() => reject(new Error('foreign claude: output closed before its pid and hook result'))));
    sh.on('error', (err) => settle(() => reject(err)));
  });
}

type Row = { sessionKey: string; entry: Record<string, unknown> };

/** OpenClaw's plugin session runtime (`api.runtime.agent.session`), host-owned rows. */
function hostStore(rows: Row[]) {
  return {
    getSessionEntryAsync: async ({ sessionKey }: { sessionKey: string; agentId?: string }) =>
      rows.find((r) => r.sessionKey === sessionKey)?.entry,
    listSessionEntriesAsync: async (_p: { agentId: string }) => rows.map((r) => ({ ...r })),
  };
}

function boundRow(sessionKey: string, sessionId: string, claudeId?: string, extra: Record<string, unknown> = {}): Row {
  return {
    sessionKey,
    entry: {
      sessionId,
      ...(claudeId ? { cliSessionIds: { 'claude-cli': claudeId }, cliSessionBindings: { 'claude-cli': { sessionId: claudeId, ...extra } } } : {}),
    },
  };
}

const allowAll = () => ({
  decision: 'allow', severity: 'benign', family: 'exec', action: 'exec', reason: 'allowed', signals: [] as string[],
});
const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 }, sensitivity: { level: 'INTERNAL' }, fragmentation: null, auditId: 1,
});

/** The OpenClaw plane: the production adapters with the host's session runtime. */
function gatewayPlane(rows: Row[]) {
  const adapters = actionLeaseAdapters(defence as never, { sessionStore: () => hostStore(rows) });
  const interceptor = createInterceptor(
    { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } } as never,
    okPipeline as never,
    { evaluateToolCall: allowAll as never, ...adapters },
  );
  return (sessionId: string, sessionKey: string, args: Record<string, unknown> = { command: COMMAND }) =>
    interceptor.handleToolCall({ toolName: 'exec', arguments: args, sessionId, sessionKey, agentId: AGENT } as never);
}

function leaseFile(): { leases: Record<string, Record<string, unknown>> } {
  return JSON.parse(readFileSync(join(stateDir, 'leases', 'leases.json'), 'utf-8'));
}

function record(scope = 'npm-publish'): Record<string, unknown> | undefined {
  const file = join(stateDir, 'leases', 'leases.json');
  return existsSync(file) ? leaseFile().leases[scope] : undefined;
}

// ── (a) cross-plane, bridged different ids ──────────────────────────────────

describe('#854 v2 (a) — the parent CLI holds; the gateway plane of the SAME session is allowed', () => {
  itLinux('fresh-minted --session-id: the hook holds as the claude child; the bound OpenClaw session re-enters', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID);
    expect(claude.hook.err).not.toContain('SESSION-LEASE refused');
    const held = record();
    expect(held?.holder).toBe(keyFor(CLAUDE_ID));
    expect(held?.pid).toBe(claude.pid);

    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
    // Re-entry, never takeover: the hold is still the CLI child's.
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
    expect(record()?.pid).toBe(claude.pid);
  });

  itLinux('resumed turn (--resume <id>) is proven the same way', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID, ['--resume', CLAUDE_ID]);
    expect(record()?.pid).toBe(claude.pid);
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
  });

  itLinux('a freeze still outranks a proven same-session pairing', async () => {
    await launchClaudeChild(CLAUDE_ID);
    writeFileSync(join(stateDir, 'DECISIONS.md'), '| FROZEN | nobody publishes to npm until the review completes |\n');
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/FROZEN/);
  });
});

describe('#854 v2 (a) — a genuinely different session is still refused', () => {
  itLinux('the hold is another OpenClaw session\'s CLI child → "held by another session"', async () => {
    await launchClaudeChild(OTHER_CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session \(sc-[a-f0-9]{16}/);
    expect(record()?.holder).toBe(keyFor(OTHER_CLAUDE_ID));
  });

  itLinux('a session with no CLI binding cannot ride a bound session\'s hold', async () => {
    // The caller's own entry binds nothing, so the store is not listed (F5):
    // the refusal cannot see that the hold is another session's and says
    // "cannot prove" — still a refusal, and the hold is untouched.
    await launchClaudeChild(OTHER_CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/cannot prove/);
    expect(record()?.holder).toBe(keyFor(OTHER_CLAUDE_ID));
  });
});

describe('#854 v2 (a) — identity that cannot be established fails closed, and says so', () => {
  itLinux('first run of a new CLI session (binding not committed yet): refused as UNPROVEN, not as "another session"', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION)]);
    const err = await call(OC_SESSION, OC_KEY).then(() => null, (e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err!.message).not.toMatch(/held by another session/);
    expect(err!.message).toMatch(/cannot prove/);
    expect(err!.message).toContain(`pid ${claude.pid}`);
    expect(err!.message).not.toContain(CLAUDE_ID); // the raw Claude id is never echoed
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
  });

  itLinux('a fork (two sessions naming one Claude id) is not proof', async () => {
    await launchClaudeChild(CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/cannot prove/);
  });

  itLinux('the store binding is mid-fork (forkNextResume): not proof, even though every other part proves', async () => {
    const claude = await launchClaudeChild(CLAUDE_ID);
    expect(record()?.pid).toBe(claude.pid);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID, { forkNextResume: true })]);
    await expect(call(OC_SESSION, OC_KEY)).rejects.toThrow(/cannot prove[^]*stale or pending/);
    // Control: the same binding without the fork flag proves.
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
  });

  itLinux('a --fork-session child is not proof even when the parent id is bound', async () => {
    await launchClaudeChild(CLAUDE_ID, ['--resume', CLAUDE_ID, '--fork-session']);
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/ShieldCortex: tool call blocked/);
  });

  it('no host session runtime (older host): the plane keeps today\'s refusal', async () => {
    writeLease({ holder: keyFor(CLAUDE_ID), pid: process.pid });
    const adapters = actionLeaseAdapters(defence as never);
    const gate = await adapters.checkActionLease!('exec', { command: COMMAND }, OC_SESSION, { sessionKey: OC_KEY, agentId: AGENT } as never);
    expect(gate?.decision.verdict).not.toBe('allow');
  });
});

describe('#854 v2 (a) — forged or claimed identity without host proof is refused', () => {
  itLinux('store binds the id, but the holder is a claude this gateway did NOT launch', async () => {
    const foreign = await launchForeignClaude(CLAUDE_ID);
    expect(record()?.pid).toBe(foreign.pid);
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });

  itTimeNs('a forged lease record names the bound id but points at a gateway child running a DIFFERENT session', async () => {
    const other = await launchClaudeChild(OTHER_CLAUDE_ID);
    // Same namespace and start time as a real write, so ONLY the launch chain can refuse it.
    writeLease({ holder: keyFor(CLAUDE_ID), pid: other.pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(other.pid) });
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
  });

  itTimeNs('a forged lease record names the bound id but points at a gateway child with no session flag at all', async () => {
    const plain = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1 << 30)'], { stdio: 'ignore' });
    children.push(plain);
    await new Promise((r) => setTimeout(r, 100));
    const plainPid = checkedPid(plain.pid);
    writeLease({ holder: keyFor(CLAUDE_ID), pid: plainPid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(plainPid) });
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });

  itLinux('the Claude id claimed in the tool call\'s own arguments is ignored', async () => {
    await launchClaudeChild(CLAUDE_ID);
    const call = gatewayPlane([boundRow(OC_KEY, OC_SESSION)]);
    await expect(call(OC_SESSION, OC_KEY, { command: COMMAND, session_id: CLAUDE_ID, cliSessionId: CLAUDE_ID }))
      .rejects.toThrow(/ShieldCortex: tool call blocked/);
  });

  itLinux('a row whose sessionId is not the calling session (reset since binding) is not proof', async () => {
    await launchClaudeChild(CLAUDE_ID);
    await expect(gatewayPlane([boundRow(OC_KEY, 'an-older-session-id', CLAUDE_ID)])(OC_SESSION, OC_KEY)).rejects.toThrow(/ShieldCortex: tool call blocked/);
  });
});

describe('#854 v2 (a) — the launch-chain rule: lineage is not identity', () => {
  const store = () => [boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)];

  itLinux('nested holder: a process naming CLAUDE_ID under ANOTHER session\'s claude child is refused', async () => {
    // The middle hop stands in for session B's claude: its own argv names B.
    const nested = await launchVia(CLAUDE_ID, [
      relayHop('-p', '--output-format', 'stream-json', '--session-id', OTHER_CLAUDE_ID), claudeHop('--session-id', CLAUDE_ID),
    ]);
    expect(nested.hook.err).not.toContain('SESSION-LEASE refused');
    expect(nested.path).toHaveLength(2); // gateway -> claude(OTHER) -> nested(CLAUDE_ID)
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
    expect(record()?.pid).toBe(nested.pid);
    await expect(gatewayPlane(store())(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
    expect(record()?.pid).toBe(nested.pid);
  });

  itLinux('exec-style chain: gateway -> /bin/sh -c "<claude --session-id CLAUDE_ID>" -> holder is refused', async () => {
    const [node, fake, ...flags] = claudeHop('--session-id', CLAUDE_ID);
    const line = `"${node}" "${fake}" ${flags.join(' ')} & wait`; // background + wait: the shell stays a hop
    const viaShell = await launchVia(CLAUDE_ID, [['/bin/sh', '-c', line]]);
    expect(viaShell.path).toHaveLength(2);
    expect(readFileSync(`/proc/${viaShell.path[1]}/cmdline`, 'utf8').split('\0')[0]).toBe('/bin/sh');
    expect(record()?.pid).toBe(viaShell.pid);
    await expect(gatewayPlane(store())(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });

  itLinux('shim layout: gateway -> shim naming CLAUDE_ID -> claude naming CLAUDE_ID is ALLOWED', async () => {
    const shimmed = await launchVia(CLAUDE_ID, [relayHop('-p', '--session-id', CLAUDE_ID), claudeHop('--session-id', CLAUDE_ID)]);
    expect(shimmed.path).toHaveLength(2);
    expect(record()?.pid).toBe(shimmed.pid);
    await expect(gatewayPlane(store())(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
    expect(record()?.pid).toBe(shimmed.pid);
  });

  itLinux('a shim naming a second id alongside CLAUDE_ID is refused', async () => {
    await launchVia(CLAUDE_ID, [
      relayHop('--session-id', CLAUDE_ID, '--resume', OTHER_CLAUDE_ID), claudeHop('--session-id', CLAUDE_ID),
    ]);
    await expect(gatewayPlane(store())(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });

  itLinux('too deep: three hops, ALL naming CLAUDE_ID, are refused', async () => {
    const deep = await launchVia(CLAUDE_ID, [
      relayHop('--session-id', CLAUDE_ID), relayHop('--session-id', CLAUDE_ID), claudeHop('--session-id', CLAUDE_ID),
    ]);
    expect(deep.path).toHaveLength(3);
    expect(record()?.pid).toBe(deep.pid);
    await expect(gatewayPlane(store())(OC_SESSION, OC_KEY)).rejects.toThrow(/held by another session/);
  });
});

/**
 * #854 r3 (Sol SHOULD-FIX): the same pairing through the plugin's REGISTERED
 * `before_tool_call` handler — `plugin.register(api)` with a fake host `api`
 * whose `runtime.agent.session` is a fake host session store, and the host's
 * hook context (`sessionId`, `sessionKey`, `agentId`) handed to the handler
 * exactly as OpenClaw hands it. The topology is the supervised one the launch
 * rule admits: this process (the gateway) -> a supervisor/shim naming the
 * Claude id -> the claude child running the real hook.
 *
 * This does NOT run a real OpenClaw binary: the gateway is this jest worker,
 * the store is a fake with OpenClaw's documented row shape, and the claude
 * child is a stand-in process with a real command line and the real hook.
 */
describe('#854 r3 — the registered before_tool_call handler path', () => {
  const okDefence = () => ({ ...defence, runDefencePipeline: okPipeline, evaluateToolCall: allowAll });

  function registeredGateway(rows: Row[]) {
    __resetConfigStateForTest();
    __setRuntimeForTest({
      callCortex: async () => null,
      isOpenClawAutoMemoryEnabled: () => false,
      loadShieldConfig: async () => ({}),
    } as never);
    __setDefenceModuleForTest(okDefence() as never);
    const hooks: Record<string, (...a: unknown[]) => unknown> = {};
    const api = {
      id: 'shieldcortex-realtime',
      name: 'ShieldCortex Real-time Scanner',
      logger: { info: () => undefined, warn: () => undefined },
      on: (name: string, handler: (...a: unknown[]) => unknown) => { hooks[name] = handler; },
      registerCommand: () => undefined,
      runtime: {
        config: {
          current: () => ({
            plugins: { entries: { 'shieldcortex-realtime': { enabled: true, config: { interceptor: { actionGuard: { enabled: true, enforce: true } } } } } },
          }),
        },
        agent: { session: hostStore(rows) },
      },
    };
    (plugin as { register: (a: unknown) => void }).register(api);
    expect(typeof hooks.before_tool_call).toBe('function');
    return (sessionId: string, sessionKey: string) =>
      hooks.before_tool_call({ toolName: 'exec', params: { command: COMMAND } }, { sessionId, sessionKey, agentId: AGENT }) as
        Promise<{ block?: boolean; blockReason?: string } | undefined>;
  }

  afterEach(() => {
    __setDefenceModuleForTest(undefined);
    __setRuntimeForTest(null);
    __resetConfigStateForTest();
  });

  itLinux('parent CLI holds through a supervisor hop; the supervised session\'s exec is allowed; a sibling session is refused', async () => {
    const held = await launchVia(CLAUDE_ID, [relayHop('-p', '--session-id', CLAUDE_ID), claudeHop('--session-id', CLAUDE_ID)]);
    expect(held.hook.err).not.toContain('SESSION-LEASE refused');
    expect(held.path).toHaveLength(2);
    expect(record()?.holder).toBe(keyFor(CLAUDE_ID));
    const before = record();

    const call = registeredGateway([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID), boundRow(OTHER_OC_KEY, OTHER_OC_SESSION, OTHER_CLAUDE_ID)]);
    await expect(call(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
    expect(record()).toEqual(before); // re-entered, never taken over or refreshed

    const sibling = await call(OTHER_OC_SESSION, OTHER_OC_KEY);
    expect(sibling?.block).toBe(true);
    expect(sibling?.blockReason).toMatch(/held by another session \(sc-[a-f0-9]{16}/);
    expect(record()).toEqual(before);
  });
});

describe('#854 v2 (a) — the hold\'s pid must be in this gateway\'s pid namespace', () => {
  function patchRecord(patch: (rec: Record<string, unknown>) => void): void {
    const file = leaseFile();
    patch(file.leases['npm-publish']);
    writeFileSync(join(stateDir, 'leases', 'leases.json'), JSON.stringify(file));
  }

  itLinux('the real hook records this namespace, and the pairing proves (control)', async () => {
    await launchClaudeChild(CLAUDE_ID);
    expect(record()?.pidNs).toBe(ownPidNs());
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY)).resolves.toBeUndefined();
  });

  itLinux('a hold from a DIFFERENT pid namespace is refused, even though its pid names our own CLI child', async () => {
    await launchClaudeChild(CLAUDE_ID);
    patchRecord((r) => { r.pidNs = 'pid:[1]'; });
    const err = await gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY).then(() => null, (e: Error) => e);
    expect(err?.message).toMatch(/cannot prove[^]*different pid namespace/);
    expect(err?.message).not.toContain('pid:[1]');
  });

  itLinux('a hold that records no pid namespace is refused on Linux (writer and reader ship together)', async () => {
    await launchClaudeChild(CLAUDE_ID);
    patchRecord((r) => { delete r.pidNs; });
    await expect(gatewayPlane([boundRow(OC_KEY, OC_SESSION, CLAUDE_ID)])(OC_SESSION, OC_KEY))
      .rejects.toThrow(/cannot prove[^]*does not record which pid namespace/);
  });
});

// ── (b) the sandbox shape ───────────────────────────────────────────────────

function writeLease(rec: Record<string, unknown>, scope = 'npm-publish'): void {
  const now = Date.now();
  mkdirSync(join(stateDir, 'leases'), { recursive: true });
  writeFileSync(join(stateDir, 'leases', 'leases.json'), JSON.stringify({
    leases: { [scope]: { acquiredAtMs: now - 4000, expiresAtMs: now + 600_000, token: 't', ...rec } },
  }));
}

function ownPidNs(): string {
  return readlinkSync('/proc/self/ns/pid');
}

function ownTimeNs(): string {
  return readlinkSync('/proc/self/ns/time');
}

function startTimeOf(pid: number): number {
  const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
  return Number(stat.slice(stat.lastIndexOf(')') + 2).split(' ')[19]);
}

function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
  if (r.status !== 0) throw new Error('dead-pid fixture failed');
  return checkedPid(Number(r.stdout));
}

describe('#854 v2 (b) — sandbox whose salt cannot be persisted', () => {
  const canDropWrite = LINUX && typeof process.getuid === 'function' && process.getuid() !== 0;
  const itRo = canDropWrite ? it : it.skip;

  function sandboxPlane() {
    delete process.env.SHIELDCORTEX_SESSION_SALT;
    const roHome = join(home, 'ro-home');
    mkdirSync(join(roHome, '.shieldcortex'), { recursive: true });
    chmodSync(join(roHome, '.shieldcortex'), 0o500); // read-only, no salt file
    const mod = {
      ...defence,
      leaseIdentityFor: (id: string | null | undefined) => defence.leaseIdentityFor(id, { home: roHome }),
      sessionKeyFor: (id: string) => defence.sessionKeyFor(id, { home: roHome }),
    };
    const adapters = actionLeaseAdapters(mod as never);
    const interceptor = createInterceptor(
      { ...DEFAULT_CONFIG, actionGuard: { enabled: true, enforce: true, autoApprove: [] } } as never,
      okPipeline as never,
      { evaluateToolCall: allowAll as never, ...adapters },
    );
    return (sessionId: string) => interceptor.handleToolCall({ toolName: 'exec', arguments: { command: COMMAND }, sessionId });
  }

  itRo('the same session is not refused by its own earlier hold (holder pid = its own process)', async () => {
    const call = sandboxPlane();
    await expect(call('sandbox-session')).resolves.toBeUndefined();
    expect(record()?.pid).toBe(process.pid);
    await expect(call('sandbox-session')).resolves.toBeUndefined();
    await expect(call('sandbox-session')).resolves.toBeUndefined();
  });

  itRo('a different session in the same sandbox is still refused', async () => {
    const call = sandboxPlane();
    await expect(call('sandbox-session')).resolves.toBeUndefined();
    await expect(call('another-sandbox-session')).rejects.toThrow(/held by another session/);
  });
});

describe('#854 v2 (b) — holder liveness is pid-namespace and start-time aware', () => {
  const opts = (self: string) => ({ self, dir: stateDir });

  itLinux('acquire records the holder\'s pid namespace and start time', () => {
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, { ...opts(keyFor('a')), holderPid: process.pid });
    expect(gate?.acquired).toBe(true);
    expect(record()?.pidNs).toBe(ownPidNs());
    expect(record()?.pidStart).toBe(startTimeOf(process.pid));
  });

  itTimeNs('a stale hold whose pid was REUSED (same namespace, different start time) is reaped, even when the pid is the caller\'s own', () => {
    writeLease({ holder: keyFor('dead-sandbox-run'), pid: process.pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(process.pid) - 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('new-sandbox-run')));
    expect(gate?.decision.verdict).toBe('allow');
    expect(record()?.holder).toBe(keyFor('new-sandbox-run'));
  });

  itTimeNs('a live holder (same namespace, same start time) still binds a different session', () => {
    writeLease({ holder: keyFor('live-peer'), pid: process.pid, pidNs: ownPidNs(), timeNs: ownTimeNs(), pidStart: startTimeOf(process.pid) });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('someone-else')));
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/held by another session/);
  });

  itLinux('a holder from ANOTHER pid namespace is never reaped by a local "no such pid"', () => {
    writeLease({ holder: keyFor('container-peer'), pid: deadPid(), pidNs: 'pid:[1]', pidStart: 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('host-session')));
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/different pid namespace/);
  });

  itLinux('a foreign-namespace pid that happens to be live here is not taken as proof of life either — the reason says so', () => {
    writeLease({ holder: keyFor('container-peer'), pid: process.pid, pidNs: 'pid:[1]', pidStart: 1 });
    const gate = evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('host-session')));
    expect(gate?.decision.verdict).toBe('held');
    expect(gate?.decision.reason).toMatch(/different pid namespace/);
  });

  itLinux('the same session re-enters regardless of pid bookkeeping', () => {
    writeLease({ holder: keyFor('me'), pid: process.pid, pidNs: 'pid:[1]', pidStart: 1 });
    expect(evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('me')))?.decision.verdict).toBe('allow');
  });

  it('legacy records without namespace/start fields keep the #438 behaviour', () => {
    writeLease({ holder: keyFor('legacy-live'), pid: process.pid });
    expect(evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('x')))?.decision.verdict).toBe('held');
    writeLease({ holder: keyFor('legacy-dead'), pid: deadPid() });
    expect(evaluateToolCallLease('exec', { command: COMMAND }, opts(keyFor('x')))?.decision.verdict).toBe('allow');
  });
});
