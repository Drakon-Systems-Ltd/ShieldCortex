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
 *   0. Linux only, and the hold's pid is THIS gateway's to judge: same pid
 *      namespace, same time namespace, a procfs that indexes this pid
 *      namespace, and the pid still names the very process instance that
 *      took the hold (its recorded start time). A pid written inside a
 *      sandbox names some unrelated process out here. Off Linux there is no
 *      lossless argv to read (`ps args` joins argv with spaces), so the
 *      proof is `unproven` and the old refusal stands.
 *   1. The holder pid is a CLI child this gateway launched AS ONE SESSION —
 *      the launch-chain rule. Walking parent links from the holder up to the
 *      gateway, the path (holder included, gateway excluded) is at most
 *      MAX_LAUNCH_CHAIN processes long: the claude child, or one launcher
 *      (a shim) in front of it. EVERY process on that path runs as this
 *      gateway's user, has a recognised Claude CLI launch shape (claudeArgs:
 *      the native `claude`, or `node <claude script>`; a shell, another
 *      interpreter or any other program is `other`), and carries, as an
 *      OPTION of that CLI's own grammar (argv read NUL-split from /proc,
 *      empty positions kept; never inside another option's value, never
 *      after an option the parser does not know, nothing after `--`), a
 *      Claude session flag (`--session-id X` / `--resume X` / `-r X`) naming
 *      exactly one id, the SAME id X on every hop; none carries
 *      `--fork-session`; and sc-HMAC(X) is exactly the lease holder. These
 *      are CURRENT process observations, not launch provenance; they are
 *      re-read after the store reads and must not have changed. Lineage
 *      alone proves nothing —
 *      everything an agent runs (a tool's shell, a process a claude child
 *      spawns) also descends from the gateway; what it cannot have is a
 *      launch path on which every hop was started as that one session.
 *   2. The gateway's own session store (api.runtime.agent.session) binds THIS
 *      OpenClaw session — its live incarnation (`entry.sessionId` equals the
 *      calling session), in its CURRENT `cliSessionBindings` binding, not
 *      mid-fork — to X, and no other session in the agent's store names X (a
 *      fork copies its parent's id until its own run settles). The store is
 *      listed only when the caller's own entry already binds X, the only path
 *      that can end in `same`, and the listing must be a complete, validated
 *      snapshot in which the caller's own row passes the same checks again;
 *      a malformed row anywhere makes the uniqueness read inconclusive.
 *
 * A `same` proof describes ONE generation of the hold (holder, pid instance,
 * namespaces, write token). The caller re-enters only through
 * evaluateToolCallLease's `crossPlaneHold`, which re-checks exactly that
 * generation on disk; anything else keeps the original refusal.
 *
 * Nothing a tool call supplies (arguments, model output) is read.
 *
 * Known limit (same-user forgery, not fixed here): argv is self-reported. A
 * process the gateway itself launched that controls its own argv and runs a
 * program named `claude` (or a script so named) — e.g. the gateway's exec
 * tool running `sh -c 'exec node ./claude --session-id A'` — has a one-hop
 * launch path of a recognised shape naming A and passes rule 1. Such a
 * process runs as the same user and can rewrite the lease file (and so the
 * holder and pid) directly anyway; rule 2 still requires the caller's own
 * store entry to bind A.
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
import fs from 'fs';
import path from 'path';

import { SESSION_KEY_RE } from './session-lease.js';
import { NS_UNKNOWN, readProcView, type ProcView } from './session-lease-store.js';

export interface ProcessInfo {
  ppid: number;
  /** The process's argv exactly as the kernel holds it (empty positions kept). */
  argv: string[];
  /** Real, effective, saved and filesystem uids (`/proc/<pid>/status` Uid:). */
  uids: number[];
  /** Start time in clock ticks since boot (`/proc/<pid>/stat` field 22). */
  start: number;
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
  /** The hold that refused the call (LeaseGateResult.held): its namespaces
   *  and start time as the writer recorded them (session-lease-store). */
  held: {
    holder: string; pid?: number | null; pidNs?: string | null; timeNs?: string | null; pidStart?: number | null;
  } | null | undefined;
  /** The calling session, as the HOST handed it to the plugin hook. */
  host: { sessionId?: string; sessionKey?: string; agentId?: string };
  store: HostSessionStoreLike | null | undefined;
  /** session-guard's sessionKeyFor — the hook plane's formula and salt. */
  keyFor: (claudeSessionId: string) => string | null | undefined;
  /** The gateway process; defaults to this process (the plugin runs in it). */
  gatewayPid?: number;
  readProcess?: ReadProcess;
  /** This gateway's namespaces and procfs view (session-lease-store
   *  readProcView); injectable for tests. */
  procView?: () => ProcView;
  /** The platform (default process.platform); injectable for tests. */
  platform?: NodeJS.Platform;
  /** This gateway's uid (default process.getuid()); injectable for tests. */
  uid?: number;
  /** One budget for ALL host-store reads of a proof (default STORE_BUDGET_MS). */
  storeTimeoutMs?: number;
  /** The clock the budget is measured on (default Date.now); injectable for tests. */
  now?: () => number;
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

/**
 * A process's argv from `/proc/<pid>/cmdline`, split on NUL with every
 * position kept (an empty argument is an empty string, not a gap). Null when
 * the area is not a clean NUL-terminated argv (a kernel thread, a zombie, a
 * process that rewrote its argument area) or is not valid UTF-8 — a lossy
 * read must never be mistaken for argument boundaries.
 */
export function splitCmdline(raw: Buffer): string[] | null {
  if (raw.length === 0 || raw[raw.length - 1] !== 0) return null;
  const body = raw.subarray(0, raw.length - 1);
  const text = body.toString('utf8');
  if (!Buffer.from(text, 'utf8').equals(body)) return null;
  return text.split('\0');
}

/**
 * Parent pid, argv, uids and start time from the process table. Linux only:
 * elsewhere there is no lossless argv (`ps args` joins argv with spaces, so a
 * word inside one argument would read as an option), and the proof refuses.
 * Null when it cannot be read.
 */
export function readProcessInfo(pid: number, platform: NodeJS.Platform = process.platform): ProcessInfo | null {
  if (platform !== 'linux') return null;
  try {
    const stat = fs.readFileSync(`/proc/${pid}/stat`, 'utf8');
    const rparen = stat.lastIndexOf(')');
    if (rparen < 0) return null;
    const fields = stat.slice(rparen + 2).split(' ');
    const ppid = Number(fields[1]);
    const start = Number(fields[19]);
    const argv = splitCmdline(fs.readFileSync(`/proc/${pid}/cmdline`));
    const uidLine = /^Uid:\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$/m.exec(fs.readFileSync(`/proc/${pid}/status`, 'utf8'));
    if (!argv || !uidLine || !Number.isInteger(ppid) || ppid < 0 || !Number.isSafeInteger(start) || start < 0) return null;
    return { ppid, argv, uids: uidLine.slice(1, 5).map(Number), start };
  } catch {
    return null;
  }
}

/**
 * The launch shapes a hop may have to count as naming a session — the Claude
 * CLI exactly as OpenClaw's `claude-cli` backend starts it (`command:
 * 'claude'`, `sessionArgs: ['--session-id', id]`, `resumeArgs: [...,
 * '--resume', id]`):
 *   - the native CLI: argv[0] is `claude` (any directory);
 *   - the npm CLI through its interpreter: argv[0] is `node`/`nodejs` and
 *     argv[1] (no interpreter options before it) is a script named `claude`
 *     or `@anthropic-ai/claude-code/cli.js` — what a `#!/usr/bin/env node`
 *     `claude` becomes. This is also the one shim shape (a claude launcher
 *     in front of the claude child).
 * Any other program — a shell (`sh -c`, `-sh` login shells), python, perl,
 * ruby, `node -e`, `node <some other script>` — is not a CLI the gateway
 * launched as that session, whatever words its argv carries: the hop is
 * `other`. Returns the CLI's own argument tokens, or null for any other shape.
 */
function claudeArgs(argv: string[]): string[] | null {
  const prog = path.basename(argv[0] ?? '');
  if (prog === 'claude') return argv.slice(1);
  if (prog === 'node' || prog === 'nodejs') {
    const script = argv[1];
    if (typeof script !== 'string' || script === '' || script.startsWith('-')) return null;
    const norm = script.replace(/\\/g, '/');
    if (path.basename(norm) === 'claude' || /(?:^|\/)@anthropic-ai\/claude-code\/cli\.m?js$/.test(norm)) return argv.slice(2);
  }
  return null;
}

/**
 * Claude CLI options that take a value (commander: a required option-argument
 * consumes the NEXT token whatever it looks like; the variadic ones then keep
 * consuming until the next option-like token). A session flag inside such a
 * value is data, not an option.
 */
const CLAUDE_VALUE_OPTIONS = new Set([
  '--output-format', '--input-format', '--setting-sources', '--model', '--fallback-model',
  '--append-system-prompt', '--append-system-prompt-file', '--system-prompt', '--system-prompt-file',
  '--permission-mode', '--permission-prompt-tool', '--mcp-config', '--settings', '--max-turns',
  '--resume-session-at', '--agents', '--agent', '--debug-file',
]);
const CLAUDE_VARIADIC_OPTIONS = new Set([
  '--allowedTools', '--allowed-tools', '--disallowedTools', '--disallowed-tools', '--add-dir', '--betas', '--plugin-dir',
]);
/** Claude CLI options that take no value. */
const CLAUDE_FLAG_OPTIONS = new Set([
  '-p', '--print', '--verbose', '--include-partial-messages', '--fork-session', '--dangerously-skip-permissions',
  '--strict-mcp-config', '--replay-user-messages', '-c', '--continue', '-d', '--debug', '--ide',
]);

/** An id as an option value: a non-empty token, not itself an option, no padding. */
const validIdToken = (v: string | undefined): v is string =>
  typeof v === 'string' && v !== '' && !v.startsWith('-') && v === v.trim();

/**
 * Claude session ids a hop names, and whether it forks. Null: the hop is not
 * a recognised Claude CLI shape (claudeArgs). `bad`: the command line is
 * ambiguous or does not name a session the way the backend launches one — a
 * session flag whose value is missing, empty, padded or an option, or one
 * that follows an option this parser does not know (which might consume it
 * as its value). `--` ends the options.
 */
function claudeSessionArgs(argv: string[]): { ids: string[]; fork: boolean; bad: boolean } | null {
  const tokens = claudeArgs(argv);
  if (!tokens) return null;
  const ids: string[] = [];
  let fork = false;
  let bad = false;
  let afterUnknownOption = false;
  for (let i = 0; i < tokens.length; i++) {
    const arg = tokens[i];
    if (arg === '--') break;
    const flag = SESSION_FLAGS.find((f) => arg === f || arg.startsWith(`${f}=`));
    if (flag) {
      if (afterUnknownOption) bad = true;
      let value: string | undefined;
      if (arg === flag) { value = tokens[i + 1]; i++; } else value = arg.slice(flag.length + 1);
      if (validIdToken(value)) ids.push(value);
      else bad = true;
      afterUnknownOption = false;
      continue;
    }
    afterUnknownOption = false;
    if (arg === '--fork-session') { fork = true; continue; }
    if (CLAUDE_FLAG_OPTIONS.has(arg) || arg.includes('=')) continue;
    if (CLAUDE_VALUE_OPTIONS.has(arg)) { i++; continue; }
    if (CLAUDE_VARIADIC_OPTIONS.has(arg)) {
      i++;
      while (i + 1 < tokens.length && !tokens[i + 1].startsWith('-')) i++;
      continue;
    }
    if (arg.startsWith('-')) afterUnknownOption = true;
  }
  return { ids, fork, bad };
}

type Hop = { pid: number; info: ProcessInfo };
type LaunchChain =
  | { kind: 'launched'; as: string; hops: Hop[] }
  | { kind: 'fork' }
  | { kind: 'not-launched' }
  | { kind: 'unreadable' }
  | { kind: 'reused' }
  | { kind: 'foreign-owner' };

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
 *   - a hop cannot be read (or its argv is not a lossless read): unreadable
 *     (unproven);
 *   - the holder's start time is not the one its hold recorded: reused — the
 *     pid now names a different process instance (unproven);
 *   - a hop does not run as this gateway's user: foreign-owner (unproven).
 *
 * Only recognised Claude CLI shapes count (claudeArgs); a hop of any other
 * shape is not-launched. A `node -r preload cli.js …` launcher is not one
 * (interpreter options before the script) and is refused.
 */
function launchChain(pid: number, gatewayPid: number, read: ReadProcess, holderStart: number, uid: number): LaunchChain {
  if (!validPid(gatewayPid) || pid === gatewayPid) return { kind: 'not-launched' };
  const chain: Hop[] = [];
  let current = pid;
  for (;;) {
    if (chain.length >= MAX_LAUNCH_CHAIN) return { kind: 'not-launched' };
    const info = read(current);
    if (!info || !Array.isArray(info.argv) || !Array.isArray(info.uids) || info.uids.length === 0) return { kind: 'unreadable' };
    if (chain.length === 0 && info.start !== holderStart) return { kind: 'reused' };
    if (!info.uids.every((u) => u === uid)) return { kind: 'foreign-owner' };
    chain.push({ pid: current, info });
    if (info.ppid === gatewayPid) break;
    if (info.ppid <= 1) return { kind: 'not-launched' };
    current = info.ppid;
  }
  const named = new Set<string>();
  let fork = false;
  for (const hop of chain) {
    const parsed = claudeSessionArgs(hop.info.argv);
    if (!parsed) return { kind: 'not-launched' };
    const own = new Set(parsed.ids);
    if (parsed.bad || own.size !== 1) return { kind: 'not-launched' };
    for (const id of own) named.add(id);
    if (parsed.fork) fork = true;
  }
  if (named.size !== 1) return { kind: 'not-launched' };
  if (fork) return { kind: 'fork' };
  return { kind: 'launched', as: [...named][0], hops: chain };
}

/**
 * The launch path is a CURRENT observation, not historical provenance, and
 * the store reads are asynchronous. Before `same` is returned every hop is
 * read again: the same parent, argv, uids and start time, or the proof fails.
 */
function unchangedHops(hops: Hop[], read: ReadProcess): boolean {
  const same = (a: unknown[], b: unknown[]) => a.length === b.length && a.every((v, i) => v === b[i]);
  return hops.every(({ pid, info }) => {
    const now = read(pid);
    return !!now && Array.isArray(now.argv) && Array.isArray(now.uids)
      && now.ppid === info.ppid && now.start === info.start && same(now.argv, info.argv) && same(now.uids, info.uids);
  });
}

const isRecord = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);

/**
 * Every native CLI session id an OpenClaw session entry names, any backend
 * and any field (current or historical) — or null when the entry is
 * malformed: not an object, no session id, or a binding field of the wrong
 * shape. A malformed row cannot be read as "names nothing".
 */
function nativeSessionIds(entry: unknown): string[] | null {
  if (!isRecord(entry) || nonBlank(entry.sessionId) === undefined) return null;
  const out: string[] = [];
  if (entry.cliSessionBindings !== undefined) {
    if (!isRecord(entry.cliSessionBindings)) return null;
    for (const b of Object.values(entry.cliSessionBindings)) {
      // The host type requires a binding's sessionId: a binding object with
      // none, a non-string or a blank one is malformed, never "names nothing".
      if (!isRecord(b)) return null;
      const id = nonBlank(b.sessionId);
      if (!id) return null;
      out.push(id);
    }
  }
  if (entry.cliSessionIds !== undefined) {
    if (!isRecord(entry.cliSessionIds)) return null;
    for (const v of Object.values(entry.cliSessionIds)) {
      if (typeof v !== 'string') return null;
      const id = nonBlank(v);
      if (id) out.push(id);
    }
  }
  if (entry.claudeCliSessionId !== undefined) {
    if (typeof entry.claudeCliSessionId !== 'string') return null;
    const legacy = nonBlank(entry.claudeCliSessionId);
    if (legacy) out.push(legacy);
  }
  return out;
}

type LiveBinding =
  | { kind: 'stale' }          // not this incarnation, malformed, pending fork, or conflicting fields
  | { kind: 'legacy' }         // named only in a field an older OpenClaw wrote (cliSessionIds alone, claudeCliSessionId)
  | { kind: 'unbound' }        // live, but no current claude-cli binding
  | { kind: 'bound'; id: string };

/**
 * The caller's own entry, judged the SAME way on every read: it must be the
 * live incarnation (`sessionId` equals the calling session) and well formed;
 * the binding is the CURRENT one (`cliSessionBindings['claude-cli']`), which
 * the host writes together with `cliSessionIds['claude-cli']` — the latter,
 * when present, must agree. An id named only in a historical field
 * (`cliSessionIds` alone, legacy `claudeCliSessionId`) is not a current
 * binding. A pending fork (`forkNextResume`) is stale.
 */
function liveBinding(entry: unknown, sessionId: string): LiveBinding {
  if (!isRecord(entry) || nonBlank(entry.sessionId) !== sessionId) return { kind: 'stale' };
  if (nativeSessionIds(entry) === null) return { kind: 'stale' };
  const bindings = entry.cliSessionBindings as Record<string, unknown> | undefined;
  const binding = bindings?.[CLAUDE_CLI_BACKEND] as Record<string, unknown> | undefined;
  const ids = entry.cliSessionIds as Record<string, unknown> | undefined;
  const current = nonBlank(binding?.sessionId);
  const mirrored = ids?.[CLAUDE_CLI_BACKEND] === undefined ? undefined : nonBlank(ids[CLAUDE_CLI_BACKEND]);
  if (binding?.forkNextResume !== undefined && binding.forkNextResume !== false) return { kind: 'stale' };
  if (current === undefined) {
    // Named only historically (or not at all): not a current binding.
    return mirrored === undefined && nonBlank(entry.claudeCliSessionId) === undefined ? { kind: 'unbound' } : { kind: 'legacy' };
  }
  if (mirrored !== undefined && mirrored !== current) return { kind: 'stale' };
  return { kind: 'bound', id: current };
}

const UNREADABLE = Symbol('unreadable');
const TIMED_OUT = Symbol('timed-out');
type StoreRead = unknown;

/** A store read against ONE shared deadline: refused before it starts when
 *  the deadline has passed, raced against the remainder, and still counted as
 *  timed out if it answered only after the deadline. */
type Budget = { deadline: number; now: () => number };

async function bounded<T>(work: () => Promise<T> | T, budget: Budget): Promise<T | typeof UNREADABLE | typeof TIMED_OUT> {
  const ms = budget.deadline - budget.now();
  if (ms <= 0) return TIMED_OUT;
  let timer: NodeJS.Timeout | undefined;
  try {
    const result = await Promise.race([
      Promise.resolve().then(work),
      new Promise<typeof TIMED_OUT>((res) => { timer = setTimeout(() => res(TIMED_OUT), ms); }),
    ]);
    return budget.now() > budget.deadline ? TIMED_OUT : result;
  } catch {
    return UNREADABLE;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function readEntry(store: HostSessionStoreLike, sessionKey: string, agentId: string, budget: Budget) {
  if (typeof store.getSessionEntryAsync === 'function') {
    return bounded<StoreRead>(() => store.getSessionEntryAsync!({ sessionKey, agentId, readConsistency: 'latest' }), budget);
  }
  if (typeof store.getSessionEntry === 'function') return bounded<StoreRead>(() => store.getSessionEntry!({ sessionKey, agentId }), budget);
  return Promise.resolve(UNREADABLE);
}

function readRows(store: HostSessionStoreLike, agentId: string, budget: Budget) {
  if (typeof store.listSessionEntriesAsync === 'function') {
    return bounded<StoreRead>(() => store.listSessionEntriesAsync!({ agentId, readConsistency: 'latest' }), budget);
  }
  if (typeof store.listSessionEntries === 'function') return bounded<StoreRead>(() => store.listSessionEntries!({ agentId, readOnly: true }), budget);
  return Promise.resolve(UNREADABLE);
}

const STORE_SLOW = 'the host session store did not answer in time';
const STORE_UNREADABLE = 'the host session store could not be read';
const INCONCLUSIVE = 'the host session store listing was incomplete or malformed, so uniqueness could not be checked';

const STALE = "this session's record of that CLI session is stale or pending (a reset or fork since it was written)";
const LEGACY = "this session's CLI session was recorded by an older OpenClaw in a field this check does not trust";

export async function proveCrossPlaneHolder(input: CrossPlaneProofInput): Promise<CrossPlaneProof> {
  try {
    const { held, host } = input;
    if (!held || typeof held.holder !== 'string' || !SESSION_KEY_RE.test(held.holder) || !validPid(held.pid)) return OTHER;
    const pid = held.pid;

    // 0. Linux only: elsewhere argv cannot be read losslessly (header).
    const platform = input.platform ?? process.platform;
    if (platform !== 'linux') {
      return unproven('the holder process cannot be read reliably on this platform (Linux only)');
    }
    const read = input.readProcess ?? ((p: number) => readProcessInfo(p, platform));

    // 0a. The pid means something here only in the namespace that wrote it,
    //     and its start time only in the same time namespace, read through a
    //     procfs that indexes our own pid namespace. Writer
    //     (session-lease-store) and reader ship in one package, so a record
    //     without these is not trusted either.
    const recorded = nonBlank(held.pidNs);
    if (!recorded) return unproven('the hold does not record which pid namespace its pid belongs to');
    if (recorded === NS_UNKNOWN) return unproven("the hold's writer could not read its pid namespace");
    const view = (input.procView ?? readProcView)();
    if (!view.pidNs) return unproven("this gateway's pid namespace could not be read");
    if (view.pidNs !== recorded) return unproven('the holder runs in a different pid namespace');
    if (!view.procfsOwn) return unproven("this gateway's /proc does not show its own pid namespace");
    const timeNs = nonBlank(held.timeNs);
    if (!timeNs || timeNs === NS_UNKNOWN || !view.timeNs || view.timeNs !== timeNs) {
      return unproven("the holder's start time cannot be compared from here (time namespace)");
    }
    if (typeof held.pidStart !== 'number' || !Number.isSafeInteger(held.pidStart)) {
      return unproven('the hold does not record when its holder process started');
    }
    const uid = input.uid ?? (typeof process.getuid === 'function' ? process.getuid() : undefined);
    if (typeof uid !== 'number') return unproven("this gateway's user could not be read");

    // 1. The holder was launched by this gateway as one Claude session.
    const chain = launchChain(pid, input.gatewayPid ?? process.pid, read, held.pidStart, uid);
    if (chain.kind === 'not-launched') return OTHER;
    if (chain.kind === 'unreadable') return unproven('the holder process could not be read');
    if (chain.kind === 'reused') return unproven('the holder pid no longer names the process that took the hold');
    if (chain.kind === 'foreign-owner') return unproven("a process on the holder's launch path runs as another user");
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
    const now = input.now ?? Date.now;
    const budget: Budget = { deadline: now() + (input.storeTimeoutMs ?? STORE_BUDGET_MS), now };

    // 2a. The caller's own entry first: only a live, current, non-forking
    //     binding to exactly `launchedAs` can end in `same`; anything else
    //     returns here without listing the store.
    const entry = await readEntry(store, sessionKey, agentId, budget);
    if (entry === TIMED_OUT) return unproven(STORE_SLOW);
    if (entry === UNREADABLE) return unproven(STORE_UNREADABLE);
    const live = liveBinding(entry, sessionId);
    if (live.kind === 'stale') return unproven(STALE);
    if (live.kind === 'legacy') return unproven(LEGACY);
    if (live.kind === 'unbound') {
      return unproven(
        'the host has not bound that CLI session to this session (a new CLI session is recorded only when its first run finishes)',
      );
    }
    // This session is bound, live, to a DIFFERENT CLI session: the holder was
    // launched as one this session is not.
    if (live.id !== launchedAs) return OTHER;

    // 2b. A complete, validated snapshot of the agent's rows: the caller's own
    //     row must appear exactly once and pass the SAME checks as 2a (the
    //     store may have changed between the reads: a reset, a pending fork,
    //     an id kept only in a historical field), and no OTHER session may
    //     name the same CLI session (a fork copies its parent's id until its
    //     own first run settles). A row that is malformed or missing fields
    //     makes uniqueness unknowable: inconclusive, never "names nothing".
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
    const rows = await readRows(store, agentId, budget);
    if (rows === TIMED_OUT) return unproven(STORE_SLOW);
    if (rows === UNREADABLE || !Array.isArray(rows)) return unproven(STORE_UNREADABLE);
    let own = 0;
    let others = 0;
    for (const row of rows) {
      if (!isRecord(row) || typeof row.sessionKey !== 'string' || !row.sessionKey.trim()) return unproven(INCONCLUSIVE);
      const named = nativeSessionIds(row.entry);
      if (named === null) return unproven(INCONCLUSIVE);
      if (row.sessionKey.trim() === sessionKey) {
        own++;
        const again = liveBinding(row.entry, sessionId);
        if (again.kind !== 'bound' || again.id !== launchedAs) return unproven(STALE);
      } else if (named.includes(launchedAs)) {
        others++;
      }
    }
    if (own !== 1) return own === 0 ? unproven(STALE) : unproven(INCONCLUSIVE);
    if (others > 0) return unproven('more than one session names that CLI session (a fork in progress)');
    // 3. The launch path is re-read after the (asynchronous) store reads: a
    //    hop whose parent, argv, uids or start time changed meanwhile is not
    //    the process that was checked — the original refusal stands.
    if (!unchangedHops(chain.hops, read)) return OTHER;
    return { verdict: 'same', holder: held.holder };
  } catch {
    return unproven('the host evidence could not be evaluated');
  }
}
