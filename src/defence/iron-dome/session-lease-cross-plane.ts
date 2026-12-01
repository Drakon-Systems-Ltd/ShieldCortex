/**
 * #854 — is the session holding this lease, on the OTHER enforcement plane,
 * this very session? Answered from host-owned evidence only.
 *
 * A Claude Code CLI launched by an OpenClaw gateway (the `claude-cli`
 * backend) sends every tool call through two planes under two DIFFERENT ids:
 * the PreToolUse hook sees Claude's session id and leases as
 * sc-HMAC(claude id) with the claude child's pid; the gateway plugin sees
 * OpenClaw's own session id. Same session, two keys — so the plugin plane was
 * refused "held by another session (sc-…, pid <its own claude child>)".
 *
 * Neither plane's context carries the other's id (OpenClaw 2026.11.13's
 * PluginHookToolContext still has no harness session id). The pairing is
 * proven instead from what the HOST owns, and every part must agree:
 *
 *   0. The hold's pid is in THIS gateway's pid namespace (Linux). A pid
 *      written inside a sandbox names some unrelated process out here.
 *   1. The holder pid is a CLI child this gateway launched AS ONE SESSION —
 *      the launch-chain rule. Walking parent links from the holder up to the
 *      gateway, the path (holder included, gateway excluded) is at most
 *      MAX_LAUNCH_CHAIN processes long: the claude child, or one launcher
 *      (a shim) in front of it. EVERY process on that path carries, as
 *      separate tokens of its own command line, a Claude session flag
 *      (`--session-id X` / `--resume X` / `-r X`) naming exactly one id, the
 *      SAME id X on every hop; none carries `--fork-session`; and
 *      sc-HMAC(X) is exactly the lease holder. Lineage alone proves nothing —
 *      everything an agent runs (a tool's shell, a process a claude child
 *      spawns) also descends from the gateway; what it cannot have is a
 *      launch path on which every hop was started as that one session.
 *   2. The gateway's own session store (api.runtime.agent.session) binds THIS
 *      OpenClaw session — its live incarnation (`entry.sessionId` equals the
 *      calling session), not mid-fork — to X, and no other session in the
 *      agent's store names X (a fork copies its parent's id until its own run
 *      settles). The store is listed only when the caller's own entry already
 *      binds X, the only path that can end in `same`.
 *
 * Nothing a tool call supplies (arguments, model output) is read.
 *
 * Known limit (same-user forgery, not fixed here): a process the gateway
 * itself launched that controls its own argv — e.g. the gateway's exec tool
 * running `sh -c 'exec node x --session-id A'` — has a one-hop launch path
 * naming A and passes rule 1. Such a process runs as the same user and can
 * rewrite the lease file (and so the holder and pid) directly anyway; rule 2
 * still requires the caller's own store entry to bind A.
 *
 * Outcomes:
 *   - `same`: proven — the caller may re-enter (never take over) the hold;
 *   - `other`: the evidence says the holder is NOT this session (another
 *     session's CLI child, or not a CLI child this gateway launched as the
 *     holder's session) — the ordinary "held by another session" refusal is
 *     the truth;
 *   - `unproven`: the evidence cannot be read or does not settle it (the
 *     commonest case: the FIRST run of a new CLI session, whose binding the
 *     host records only when the run finishes). The caller must still
 *     refuse, but must not blame "another session".
 */
import { execFileSync } from 'child_process';
import fs from 'fs';

import { SESSION_KEY_RE } from './session-lease.js';
import { ownPidNamespace } from './session-lease-store.js';

export interface ProcessInfo {
  ppid: number;
  argv: string[];
}

export type ReadProcess = (pid: number) => ProcessInfo | null;

/** The slice of OpenClaw's plugin session runtime this module reads. */
export interface HostSessionStoreLike {
  getSessionEntryAsync?: (p: { sessionKey: string; agentId?: string; readConsistency?: 'latest' }) => Promise<unknown>;
  getSessionEntry?: (p: { sessionKey: string; agentId?: string }) => unknown;
  listSessionEntriesAsync?: (p: { agentId: string; readConsistency?: 'latest' }) => Promise<unknown>;
  listSessionEntries?: (p?: { agentId?: string; readOnly?: boolean }) => unknown;
}

export interface CrossPlaneProofInput {
  /** The hold that refused the call (LeaseGateResult.held). `pidNs` is the
   *  pid namespace its writer recorded (session-lease-store, Linux only). */
  held: { holder: string; pid?: number | null; pidNs?: string | null } | null | undefined;
  /** The calling session, as the HOST handed it to the plugin hook. */
  host: { sessionId?: string; sessionKey?: string; agentId?: string };
  store: HostSessionStoreLike | null | undefined;
  /** session-guard's sessionKeyFor — the hook plane's formula and salt. */
  keyFor: (claudeSessionId: string) => string | null | undefined;
  /** The gateway process; defaults to this process (the plugin runs in it). */
  gatewayPid?: number;
  readProcess?: ReadProcess;
  /** This gateway's pid namespace (`/proc/self/ns/pid`); injectable for tests. */
  pidNamespace?: () => string | null;
  /** One budget for ALL host-store reads of a proof (default STORE_BUDGET_MS). */
  storeTimeoutMs?: number;
}

export type CrossPlaneProof =
  | { verdict: 'same'; holder: string }
  | { verdict: 'other' }
  | { verdict: 'unproven'; why: string };

const OTHER: CrossPlaneProof = { verdict: 'other' };
const CLAUDE_CLI_BACKEND = 'claude-cli';
const SESSION_FLAGS = ['--session-id', '--resume', '-r'];

/**
 * The longest launch path, in processes, from the lease holder up to (not
 * including) the gateway: the claude child itself (gateway -> claude), or ONE
 * launcher in front of it (gateway -> shim -> claude, e.g. a node wrapper
 * that re-spawns the CLI with the same argv). The gateway's claude-cli
 * backend builds nothing deeper. Every process on the path must itself carry
 * the session flag (launchChain); keeping the path this short means a
 * process an agent runs — a tool's shell, anything a claude child spawns —
 * cannot borrow a CLI child's place in the tree by sitting below it.
 */
const MAX_LAUNCH_CHAIN = 2;

/**
 * One budget for every host-store read a proof makes (the caller's entry,
 * then — only when that entry binds the holder's id — the agent's rows).
 * 2 s: the plugin hook awaits this before answering a call that is already
 * refused, so it bounds how long a refusal can stall; a large store has been
 * seen to list in 0.6-1.4 s, which is why rows are listed only when they can
 * change the outcome.
 */
const STORE_BUDGET_MS = 2000;

const validPid = (pid: unknown): pid is number => typeof pid === 'number' && Number.isInteger(pid) && pid > 1;

function nonBlank(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function unproven(why: string): CrossPlaneProof {
  return { verdict: 'unproven', why };
}

/** Parent pid + argv from the process table. Null when it cannot be read. */
export function readProcessInfo(pid: number): ProcessInfo | null {
  try {
    if (process.platform === 'linux') {
      const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
      const rparen = stat.lastIndexOf(')');
      if (rparen < 0) return null;
      const ppid = Number(stat.slice(rparen + 2).split(' ')[1]);
      const argv = fs.readFileSync(`/proc/${pid}/cmdline`).toString('utf8').split('\0').filter(Boolean);
      return Number.isInteger(ppid) && ppid >= 0 && argv.length > 0 ? { ppid, argv } : null;
    }
    if (process.platform === 'darwin' || process.platform === 'freebsd' || process.platform === 'openbsd') {
      const line = execFileSync('ps', ['-ww', '-o', 'ppid=,args=', '-p', String(pid)], {
        encoding: 'utf8', timeout: 1000, stdio: ['ignore', 'pipe', 'ignore'],
      }).trim();
      const match = line.match(/^(\d+)\s+(.+)$/);
      return match ? { ppid: Number(match[1]), argv: match[2].split(/\s+/) } : null;
    }
    return null;
  } catch {
    return null;
  }
}

/** Claude session ids named on a command line, and whether it forks. */
function claudeSessionArgs(argv: string[]): { ids: string[]; fork: boolean } {
  const ids: string[] = [];
  let fork = false;
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--fork-session') fork = true;
    for (const flag of SESSION_FLAGS) {
      if (arg === flag && i + 1 < argv.length) ids.push(argv[i + 1]);
      else if (arg.startsWith(`${flag}=`)) ids.push(arg.slice(flag.length + 1));
    }
  }
  return { ids: ids.map((id) => id.trim()).filter(Boolean), fork };
}

type LaunchChain =
  | { kind: 'launched'; as: string }
  | { kind: 'fork' }
  | { kind: 'not-launched' }
  | { kind: 'unreadable' };

/**
 * The launch-chain rule (header, rule 1): was `pid` launched by `gatewayPid`
 * as exactly one Claude session, and which one?
 *
 *   - the path does not reach the gateway within MAX_LAUNCH_CHAIN processes
 *     (or reaches pid 1 first): not-launched — not this gateway's CLI child;
 *   - a hop on the path names no session (as its own argv tokens), names two,
 *     or names a different one than another hop: not-launched. This is
 *     `other`, not `unproven`, on purpose: the claude-cli backend puts the
 *     flag on every CLI child it starts, so such a hop is something the
 *     gateway did NOT start as that session — an agent's shell, another
 *     session's claude, a process one of them spawned. Saying "unproven"
 *     would tell the caller the hold "may be its own" about a process that
 *     demonstrably is not a CLI child launched as that session. Both refuse.
 *   - every hop names the same one id but some hop forks: fork (a genuine
 *     CLI child whose NEW id the host has not recorded — unproven);
 *   - a hop cannot be read: unreadable (unproven).
 *
 * Fail-closed note: a launcher that itself takes `-r` for something else
 * (`node -r preload cli.js …`) names a second "id" and is refused.
 */
function launchChain(pid: number, gatewayPid: number, read: ReadProcess): LaunchChain {
  if (!validPid(gatewayPid) || pid === gatewayPid) return { kind: 'not-launched' };
  const path: ProcessInfo[] = [];
  let current = pid;
  for (;;) {
    if (path.length >= MAX_LAUNCH_CHAIN) return { kind: 'not-launched' };
    const info = read(current);
    if (!info) return { kind: 'unreadable' };
    path.push(info);
    if (info.ppid === gatewayPid) break;
    if (info.ppid <= 1) return { kind: 'not-launched' };
    current = info.ppid;
  }
  const named = new Set<string>();
  let fork = false;
  for (const hop of path) {
    const { ids, fork: forks } = claudeSessionArgs(hop.argv);
    const own = new Set(ids);
    if (own.size !== 1) return { kind: 'not-launched' };
    for (const id of own) named.add(id);
    if (forks) fork = true;
  }
  if (named.size !== 1) return { kind: 'not-launched' };
  if (fork) return { kind: 'fork' };
  return { kind: 'launched', as: [...named][0] };
}

/** Every native CLI session id an OpenClaw session entry names, any backend. */
function nativeSessionIds(entry: unknown): string[] {
  if (!entry || typeof entry !== 'object') return [];
  const e = entry as Record<string, unknown>;
  const out: string[] = [];
  if (e.cliSessionBindings && typeof e.cliSessionBindings === 'object') {
    for (const b of Object.values(e.cliSessionBindings as Record<string, unknown>)) {
      const id = nonBlank((b as Record<string, unknown> | null)?.sessionId);
      if (id) out.push(id);
    }
  }
  if (e.cliSessionIds && typeof e.cliSessionIds === 'object') {
    for (const v of Object.values(e.cliSessionIds as Record<string, unknown>)) {
      const id = nonBlank(v);
      if (id) out.push(id);
    }
  }
  const legacy = nonBlank(e.claudeCliSessionId);
  if (legacy) out.push(legacy);
  return out;
}

/** This entry's own `claude-cli` binding. */
function claudeBinding(entry: Record<string, unknown>): { id?: string; forking: boolean } {
  const bindings = entry.cliSessionBindings as Record<string, unknown> | undefined;
  const binding = bindings && typeof bindings === 'object'
    ? (bindings[CLAUDE_CLI_BACKEND] as Record<string, unknown> | undefined)
    : undefined;
  const ids = entry.cliSessionIds as Record<string, unknown> | undefined;
  const id = nonBlank(binding?.sessionId) ?? (ids && typeof ids === 'object' ? nonBlank(ids[CLAUDE_CLI_BACKEND]) : undefined);
  return { id, forking: binding?.forkNextResume === true };
}

const UNREADABLE = Symbol('unreadable');
const TIMED_OUT = Symbol('timed-out');
type StoreRead = unknown;

async function bounded<T>(work: () => Promise<T> | T, ms: number): Promise<T | typeof UNREADABLE | typeof TIMED_OUT> {
  if (ms <= 0) return TIMED_OUT;
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      Promise.resolve().then(work),
      new Promise<typeof TIMED_OUT>((res) => { timer = setTimeout(() => res(TIMED_OUT), ms); }),
    ]);
  } catch {
    return UNREADABLE;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function readEntry(store: HostSessionStoreLike, sessionKey: string, agentId: string, ms: number) {
  if (typeof store.getSessionEntryAsync === 'function') {
    return bounded<StoreRead>(() => store.getSessionEntryAsync!({ sessionKey, agentId, readConsistency: 'latest' }), ms);
  }
  if (typeof store.getSessionEntry === 'function') return bounded<StoreRead>(() => store.getSessionEntry!({ sessionKey, agentId }), ms);
  return Promise.resolve(UNREADABLE);
}

function readRows(store: HostSessionStoreLike, agentId: string, ms: number) {
  if (typeof store.listSessionEntriesAsync === 'function') {
    return bounded<StoreRead>(() => store.listSessionEntriesAsync!({ agentId, readConsistency: 'latest' }), ms);
  }
  if (typeof store.listSessionEntries === 'function') return bounded<StoreRead>(() => store.listSessionEntries!({ agentId, readOnly: true }), ms);
  return Promise.resolve(UNREADABLE);
}

const STORE_SLOW = 'the host session store did not answer in time';
const STORE_UNREADABLE = 'the host session store could not be read';

export async function proveCrossPlaneHolder(input: CrossPlaneProofInput): Promise<CrossPlaneProof> {
  try {
    const { held, host } = input;
    if (!held || typeof held.holder !== 'string' || !SESSION_KEY_RE.test(held.holder) || !validPid(held.pid)) return OTHER;
    const pid = held.pid;
    const read = input.readProcess ?? readProcessInfo;

    // 0. The pid means something here only in the namespace that wrote it.
    //    Writer (session-lease-store) and reader ship in one package, so on
    //    Linux a record without a namespace is not trusted either.
    if (process.platform === 'linux') {
      const recorded = nonBlank(held.pidNs);
      if (!recorded) return unproven('the hold does not record which pid namespace its pid belongs to');
      const mine = (input.pidNamespace ?? ownPidNamespace)();
      if (!mine) return unproven("this gateway's pid namespace could not be read");
      if (mine !== recorded) return unproven('the holder runs in a different pid namespace');
    }

    // 1. The holder was launched by this gateway as one Claude session.
    const chain = launchChain(pid, input.gatewayPid ?? process.pid, read);
    if (chain.kind === 'not-launched') return OTHER;
    if (chain.kind === 'unreadable') return unproven('the holder process could not be read');
    if (chain.kind === 'fork') return unproven('it is a forked CLI session, whose new id the host has not recorded yet');
    const launchedAs = chain.as;
    let matches = false;
    try { matches = input.keyFor(launchedAs) === held.holder; } catch { matches = false; }
    // The process was launched as a session whose key is not the holder: the
    // record does not describe this process (forged or stale), and nothing
    // ties the hold to the caller.
    if (!matches) return OTHER;

    // 2. The host's session store binds THIS session, and only it, to that id.
    const sessionKey = nonBlank(host.sessionKey);
    const sessionId = nonBlank(host.sessionId);
    const agentId = nonBlank(host.agentId);
    if (!sessionKey || !sessionId || !agentId) return unproven('the host did not identify the calling session');
    const store = input.store;
    if (!store || typeof store !== 'object') return unproven('this host exposes no session store to plugins');
    const deadline = Date.now() + (input.storeTimeoutMs ?? STORE_BUDGET_MS);

    // 2a. The caller's own entry first: only a live, non-forking binding to
    //     exactly `launchedAs` can end in `same`; anything else returns here
    //     without listing the store.
    const entry = await readEntry(store, sessionKey, agentId, deadline - Date.now());
    if (entry === TIMED_OUT) return unproven(STORE_SLOW);
    if (entry === UNREADABLE) return unproven(STORE_UNREADABLE);
    const live = entry && typeof entry === 'object' && nonBlank((entry as Record<string, unknown>).sessionId) === sessionId
      ? claudeBinding(entry as Record<string, unknown>)
      : undefined;
    if (!live) {
      return unproven("this session's record of that CLI session is stale or pending (a reset or fork since it was written)");
    }
    if (live.id === undefined) {
      return unproven(
        'the host has not bound that CLI session to this session (a new CLI session is recorded only when its first run finishes)',
      );
    }
    // This session is bound, live, to a DIFFERENT CLI session: the holder was
    // launched as one this session is not.
    if (live.id !== launchedAs) return OTHER;
    if (live.forking) {
      return unproven("this session's record of that CLI session is stale or pending (a reset or fork since it was written)");
    }

    // 2b. No OTHER session may name the same CLI session (a fork copies its
    //     parent's id until its own first run settles).
    //
    //     This lists the CALLER's agent store only (agentId). A duplicate
    //     binding in another agent's store is not seen. Acceptable: OpenClaw
    //     keeps one session store per agent and forks a session within its
    //     own agent, so the duplicate this check exists for (a fork in
    //     progress) is always in the same store; a CLI session id named in
    //     another agent's store is not produced by the host, only by a
    //     same-user write to the store files — the forgery class this module
    //     does not claim to stop (header, known limit). Listing every agent's
    //     store would multiply the cost bounded above.
    const rows = await readRows(store, agentId, deadline - Date.now());
    if (rows === TIMED_OUT) return unproven(STORE_SLOW);
    if (rows === UNREADABLE || !Array.isArray(rows)) return unproven(STORE_UNREADABLE);
    const owners = new Set<string>();
    for (const row of rows) {
      const r = row as { sessionKey?: unknown; entry?: unknown } | null;
      if (!r || typeof r !== 'object' || typeof r.sessionKey !== 'string') return unproven(STORE_UNREADABLE);
      if (nativeSessionIds(r.entry).includes(launchedAs)) owners.add(r.sessionKey);
    }
    if (owners.size === 1 && owners.has(sessionKey)) return { verdict: 'same', holder: held.holder };
    if (owners.size > 1) return unproven('more than one session names that CLI session (a fork in progress)');
    // The entry read above binds it but the listing does not: the store
    // changed between the two reads.
    return unproven("this session's record of that CLI session is stale or pending (a reset or fork since it was written)");
  } catch {
    return unproven('the host evidence could not be evaluated');
  }
}
