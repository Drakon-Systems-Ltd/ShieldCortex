/**
 * #854 — is the session holding this lease, on the OTHER enforcement plane,
 * this very session? Answered from host-owned evidence only.
 *
 * A Claude Code CLI that an OpenClaw gateway runs (the `claude-cli`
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
 *   1. The holder pid CURRENTLY looks like a CLI child this gateway runs AS
 *      ONE SESSION — the launch-chain rule. Walking parent links from the
 *      holder up to the gateway, the path (holder included, gateway
 *      excluded) is at most MAX_LAUNCH_CHAIN processes long: the claude
 *      child, or one launcher (a shim) in front of it. EVERY process on that
 *      path runs as this gateway's user, has a recognised Claude CLI launch
 *      shape (claudeArgs: the native `claude`, or `node <claude script>`; a
 *      shell, another interpreter or any other program is `other`), and its
 *      whole argv (read NUL-split from /proc, empty positions kept) parses
 *      in the supported option grammar of the backend's binding-capable
 *      launch shapes (CLAUDE_GENERATED_OPTIONS: every token consumed by a
 *      known option of its exact arity; any unknown option or stray token
 *      anywhere is `other`). That is an option grammar, not the exact
 *      invocation: option order, required print settings and most values
 *      are not checked. It has exactly ONE session option (`--session-id X` /
 *      `--resume X` / `-r X`), the SAME id X on every hop; none carries
 *      `--fork-session`; and sc-HMAC(X) is exactly the lease holder. These
 *      are CURRENTLY SAMPLED process observations, not launch provenance:
 *      nothing here proves who started a process or with what argv, only
 *      what /proc shows now. They are re-read after the store reads and must
 *      not have changed. Lineage alone proves nothing — everything an agent
 *      runs (a tool's shell, a process a claude child spawns) also descends
 *      from the gateway; what it cannot have, short of the known limit
 *      below, is a launch path on which every hop shows that one session.
 *      ONE exception (owner decision, 5 Dec), tried only when that rule
 *      refuses: OpenClaw's own process relay (relayLaunchChain). On Linux,
 *      OpenClaw 2026.12.2 starts the CLI under that relay when the spawn
 *      asks to own its process tree (its Claude CLI transport always does)
 *      or the gateway runs as a managed service (OPENCLAW_SERVICE_MARKER).
 *      Launches outside the relay are left to the rule above, as before,
 *      with nothing assumed about their topology (that route can still go
 *      through OpenClaw's spawn broker). The holder passes every per-hop
 *      check above, and its parent is identified exactly as OpenClaw's
 *      relay anchor (`node <install>/
 *      dist/process/supervisor/service-child-group-anchor.js`, running the
 *      gateway's own executable file as the gateway's user), whose parent is
 *      the gateway or the spawn broker (`node <install>/dist/process/
 *      spawn-broker/worker.js`, same rules) whose parent is the gateway.
 *      Those relay hops name no session; they are identified by exact argv,
 *      executable identity and parent, never by "not a known-bad shape",
 *      and every qualifier is re-read with the rest. Relay evidence that
 *      cannot be read or identified leaves the rule above's result (for
 *      relay-only evidence, `other`).
 *   2. The gateway's own session store (api.runtime.agent.session) binds THIS
 *      OpenClaw session — its live incarnation (`entry.sessionId` equals the
 *      calling session), in its CURRENT `cliSessionBindings` binding, not
 *      mid-fork — to X, and no other row the caller's AGENT store returns
 *      names X: per-agent uniqueness over the returned, validated rows. It
 *      is not global: another agent's store is not listed. And it is not
 *      proven complete: OpenClaw 2026.12.2's listing silently omits rows it
 *      cannot decode (pinned by the known-limit test). The store is listed
 *      only when the caller's own entry already binds X, the only path that
 *      can end in `same`; the caller's own row must appear exactly once and
 *      pass the same checks again, and a malformed returned row makes the
 *      uniqueness read inconclusive.
 *
 * A `same` proof describes ONE generation of the hold (holder, pid instance,
 * namespaces, write token). The caller re-enters only through
 * evaluateToolCallLease's `crossPlaneHold`, which re-checks exactly that
 * generation on disk; anything else keeps the original refusal.
 *
 * Nothing a tool call supplies (arguments, model output) is read.
 *
 * Known limits (not fixed here):
 *   - argv is self-reported. A process descending from the gateway that
 *     controls its own argv and runs a program named `claude` (or a script
 *     so named) with the backend's argv — e.g. the gateway's exec tool
 *     running `sh -c 'exec node ./claude -p --session-id A'` — has a one-hop
 *     launch path of a recognised shape naming A and passes rule 1. Such a
 *     process runs as the same user and can rewrite the lease file (and so
 *     the holder and pid) directly anyway; rule 2 still requires the
 *     caller's own store entry to bind A. The relay exception rests on the
 *     same footing: a process running as the gateway's user can present the
 *     relay hops' argv shapes too (the same-user residual accepted on 2 Dec).
 *   - a CLI session id may legitimately appear in more than one session: a
 *     host fork copies the parent's binding into the child (pending,
 *     `forkNextResume`) — including, through the gateway's ordinary
 *     create-session path, into a session of ANOTHER agent, whose store this
 *     check does not list. A caller that is itself the pending fork still
 *     refuses (rule 2: a pending fork is stale); a parent whose fork sits in
 *     another agent's store is not seen.
 *   - the per-agent uniqueness check (rule 2) sees only the rows the host
 *     returns: OpenClaw 2026.12.2's session listing silently drops rows it
 *     cannot decode and gives plugins no completeness signal.
 *   - the relay anchor is a Linux child subreaper: a descendant of the CLI
 *     that loses its parent (a process an agent ran) is re-parented to the
 *     anchor and becomes its direct child. Unlike the direct rule, the relay
 *     hop therefore does not keep agent-run processes out of the holder's
 *     position; that rests on the same-user residual (such a process would
 *     also have to be the recorded holder, i.e. have written the lease).
 *   - the relay's install root is the entry's install root, kept only
 *     when V8's reported file name for register()'s immediate host caller
 *     is canonical and directly in `<root>/dist/` of that same OpenClaw
 *     package (captureOpenClawInstallRoot, once per process). A file name
 *     is not an attestation of where the code came from; other code in the
 *     gateway process is already fully trusted (the same-process residual).
 *     The root is a path, not an identity of a release: the files under it
 *     can still change after registration, and the manifest read's
 *     O_NOFOLLOW covers only the last path component, not the ancestor
 *     directories. When that caller and the entry disagree, or no caller
 *     frame can be read, the relay is refused; the plugin is unaffected.
 *   - macOS is refused (no lossless argv read in Node there; rule 0), relay
 *     or not. Windows does not use this relay; nothing changes there.
 *
 * Upstream asks (OpenClaw) that would retire parts of this:
 *   - a plugin-visible completeness signal on the session listing (row
 *     count, or a decode-failure count);
 *   - the Claude session id in the plugin hook's context, so neither the
 *     launch-chain walk nor the relay exception is needed.
 *
 * Outcomes:
 *   - `same`: proven — the caller may re-enter (never take over) the hold;
 *   - `other`: the evidence as read says the holder is NOT this session:
 *     another session's CLI child, or a launch path that is not the
 *     backend's (a hop of another program shape, an argv outside the
 *     generated grammar, no or several session options, another id) — the
 *     ordinary "held by another session" refusal stands, unchanged;
 *   - `unproven`: the evidence cannot be read, changed while it was being
 *     read, or does not settle it (the commonest case: the FIRST run of a
 *     new CLI session, whose binding the host records only when the run
 *     finishes). The caller must still refuse, but must not blame "another
 *     session". Only this outcome gets the "cannot prove" wording.
 */
import fs from 'fs';
import path from 'path';

import { SESSION_KEY_RE } from './session-lease.js';
import { NS_UNKNOWN, PID_UNVERIFIED, readProcView, type ProcView } from './session-lease-store.js';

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
  /** The relay exception (relayLaunchChain) only — injectable for tests,
   *  never set by production callers. This gateway's OpenClaw install root
   *  (default: the value captureOpenClawInstallRoot captured at plugin
   *  registration; null when never captured or not determinable). */
  openclawRoot?: () => string | null;
  /** The relay exception only: a process's executable — `/proc/<pid>/exe`'s
   *  link text and the running file's device and inode (default
   *  readExeIdentity); null when it cannot be read. */
  exeIdentity?: (pid: number) => ExeIdentity | null;
  /** The relay exception only: the device and inode of the file a path
   *  names (default fs.statSync); null when it cannot be read. */
  statFile?: (p: string) => FileIdentity | null;
  /** The relay exception only: a path's realpath (default
   *  fs.realpathSync.native); null when it cannot be resolved. */
  realpath?: (p: string) => string | null;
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
 * that re-spawns the CLI with the same argv). This is the owner-ruled rule
 * (2 Dec). Every process on the path must itself carry the session flag
 * (launchChain); keeping the path this short means a process an agent runs —
 * a tool's shell, anything a claude child spawns — cannot borrow a CLI
 * child's place in the tree by sitting below it (an orphan is re-parented to
 * init or a user manager, never to the gateway). That property is the direct
 * rule's only; the relay exception below does not have it.
 *
 * The ONE exception (owner decision, 5 Dec): on Linux, OpenClaw 2026.12.2
 * starts the CLI through its own process relay when the spawn asks to own
 * its process tree (its Claude CLI transport always does) or the gateway
 * runs as a managed service — a node process running
 * `<install>/dist/process/supervisor/service-child-group-anchor.js`, on many
 * hosts itself started by the spawn broker (`node
 * <install>/dist/process/spawn-broker/worker.js`) — whose argv names no
 * session. Only when this rule refuses (not-launched) is that path
 * considered, by a separate recogniser (relayLaunchChain) with its own exact
 * envelope; it never widens this rule. The anchor is a child subreaper, so
 * the relay hop does NOT keep agent-run processes out of the holder's
 * position (see RELAY_ANCHOR_SCRIPT).
 */
const MAX_LAUNCH_CHAIN = 2;

/**
 * The relay exception's two scripts, relative to the gateway's OpenClaw
 * install root (OpenClaw 2026.12.2):
 *   - the anchor: createServiceChildRelayAdapter → prepareServiceChildRelay
 *     (dist/child-*.mjs) chooses `serviceChildGroupAnchor` on Linux;
 *     spawnServiceChildRelay starts it as
 *     `[resolveLaunchableNodePath(), ...resolveRuntimeWorkerArgv(url)]`,
 *     which for node is `[process.execPath, <dist root>/process/supervisor/
 *     service-child-group-anchor.js]` (runtime-worker-url-*.mjs: no flags
 *     for node; Bun inserts `--no-install`, a shape not accepted here). The
 *     dist root is resolveRuntimeProcessDistRoot over the bundle's own
 *     import.meta.url — a realpath'd module location. A `prlimit --core=0:0
 *     --` prefix (linux-core-dump-*.mjs, agent-tool intent) execs, so it is
 *     never a hop; the anchor spawns the CLI directly
 *     (spawnWithInheritedOomScore: the `sh -c … exec` wrapper execs too).
 *     The relay is taken by createChildAdapter (dist/child-*.mjs) off
 *     Windows, with no owned worker, when `ownProcessTree` is set (the
 *     Claude CLI transport: createClaudeCliProcessOwner → cli-process-*.mjs
 *     → createOwnedStdioProcess, owned-stdio-*.mjs) or
 *     `OPENCLAW_SERVICE_MARKER` is set (a managed service install).
 *     The anchor is a CHILD SUBREAPER on Linux: prepareServiceChildRelay
 *     sets useLinuxSubreaper, createServiceChildStart sends `treeOwnership:
 *     'linux-subreaper'`, and the anchor's startCommand
 *     (service-child-group-anchor.js) calls acquireLinuxChildSubreaper
 *     (service-child-group-anchor-linux-child-subreaper-*.mjs:
 *     becomeChildSubreaper, then isChildSubreaper) before it spawns the CLI.
 *     So orphaned descendants of the CLI become the anchor's direct
 *     children: the anchor's child is not necessarily the process it
 *     spawned.
 *   - the spawn broker: BrokerHost.start (dist/host-*.mjs) spawns
 *     `[process.execPath, ...resolveRuntimeWorkerArgv(<dist root>/process/
 *     spawn-broker/worker.js)]`, detached, as a direct child of the gateway;
 *     its `launch` handler spawns the requested argv directly.
 */
const RELAY_ANCHOR_SCRIPT = ['dist', 'process', 'supervisor', 'service-child-group-anchor.js'] as const;
const RELAY_BROKER_SCRIPT = ['dist', 'process', 'spawn-broker', 'worker.js'] as const;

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

/** A file's identity: the device and inode a path (or a /proc exe link) reaches. */
export interface FileIdentity { dev: number | bigint; ino: number | bigint }
/** A process's executable: `/proc/<pid>/exe`'s link text and the identity of the running file. */
export interface ExeIdentity extends FileIdentity { path: string }

const validInode = (v: unknown): boolean =>
  (typeof v === 'bigint' && v >= 0n) || (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0);
const validIdentity = (v: unknown): v is FileIdentity =>
  !!v && typeof v === 'object' && validInode((v as FileIdentity).dev) && validInode((v as FileIdentity).ino);
const sameFile = (a: FileIdentity, b: FileIdentity) => String(a.dev) === String(b.dev) && String(a.ino) === String(b.ino);

/**
 * A usable executable reading: an absolute link target that is not the
 * kernel's ` (deleted)` form (the file it named is gone or replaced), with a
 * valid file identity. Anything else is not positively identified.
 */
function usableExe(v: unknown): v is ExeIdentity {
  if (!validIdentity(v)) return false;
  const p = (v as { path?: unknown }).path;
  return typeof p === 'string' && path.posix.isAbsolute(p) && !p.endsWith(' (deleted)');
}

/**
 * The relay exception only: a process's executable — the target of
 * `/proc/<pid>/exe` (link text) and the device and inode of the file the
 * kernel runs for it (`stat` follows that link to the running inode, even
 * when the path has since been replaced). Null when either cannot be read.
 * Linux only.
 */
export function readExeIdentity(pid: number, platform: NodeJS.Platform = process.platform): ExeIdentity | null {
  if (platform !== 'linux') return null;
  try {
    const link = `/proc/${pid}/exe`;
    const target = fs.readlinkSync(link);
    const st = fs.statSync(link, { bigint: true });
    return typeof target === 'string' && target !== '' ? { path: target, dev: st.dev, ino: st.ino } : null;
  } catch {
    return null;
  }
}

/** The identity of the file a path names (following links), or null. */
function statIdentityOrNull(p: string): FileIdentity | null {
  try {
    const st = fs.statSync(p, { bigint: true });
    return { dev: st.dev, ino: st.ino };
  } catch {
    return null;
  }
}

function realpathOrNull(p: string): string | null {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return null;
  }
}

const isErrno = (err: unknown, code: string) => !!err && typeof err === 'object' && (err as { code?: unknown }).code === code;

/**
 * Read one `package.json` candidate WITHOUT following a link and without
 * the ordinary FIFO-open wait: opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`
 * (which prevents the ordinary wait for a writer when that name is a FIFO;
 * it does not make every filesystem read non-stalling — a slow device or
 * network filesystem can still delay it), then `fstat`ed on that
 * descriptor — it must be a regular file — and read from the same
 * descriptor. Only the open's own error is thrown as is (ENOENT
 * for an absent name; ELOOP for a symlink, dangling or not). Any failure
 * after a successful open (not a regular file, a read or close error) is
 * thrown as EMANIFEST, never as ENOENT, so it can never let the walk
 * continue. O_NOFOLLOW covers the final component only; it does not pin
 * the ancestor directories. Without O_NOFOLLOW or O_NONBLOCK (not Linux)
 * it reads nothing.
 */
function readManifestNoFollow(p: string): string {
  const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
  if (typeof O_NOFOLLOW !== 'number' || typeof O_NONBLOCK !== 'number') {
    throw Object.assign(new Error('O_NOFOLLOW or O_NONBLOCK is unavailable'), { code: 'ENOTSUP' });
  }
  const fd = fs.openSync(p, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  const afterOpen = (cause: unknown) => Object.assign(new Error('package.json unusable after open'), { code: 'EMANIFEST', cause });
  let text: string;
  try {
    if (!fs.fstatSync(fd).isFile()) throw new Error('not a regular file');
    text = fs.readFileSync(fd, 'utf8');
  } catch (err) {
    try { fs.closeSync(fd); } catch { /* already failing */ }
    throw afterOpen(err);
  }
  try {
    fs.closeSync(fd);
  } catch (err) {
    throw afterOpen(err);
  }
  return text;
}

/**
 * The relay exception only: an OpenClaw install root, from the entry script
 * the gateway process was started with (`process.argv[1]`, already
 * absolute: Node's own parse of the command line, so no node option grammar
 * has to be guessed; OpenClaw's launcher re-spawns with `--import <preload>`
 * and the caller's execArgv before the entry, an open set). The entry's
 * realpath is walked up to the NEAREST `package.json`, each candidate read
 * without following its last component, opened with O_NONBLOCK, which
 * prevents the ordinary wait for a FIFO writer but does not make every read
 * non-stalling (readManifestNoFollow); that file must be a regular file
 * reading as an object whose `name` is exactly `openclaw`, and its directory
 * (realpath'd) is the root. Only an ABSENT candidate (ENOENT from the open
 * itself) lets the walk continue upward; any error after a successful open
 * gives null. Null — the relay exception does not apply — when there is no
 * entry, it cannot be resolved, a candidate exists but is unusable (a
 * symlink, dangling or not; a directory, FIFO or other non-regular file;
 * unreadable; malformed), the nearest one is not OpenClaw's, or none is
 * found. Linux paths only (path.posix), whatever the host.
 *
 * Production reads this ONCE, at plugin registration, and keeps the result
 * only when register()'s immediate host caller is a file directly in
 * `<root>/dist/` of that package (resolveLoadedOpenClawInstallRoot,
 * captureOpenClawInstallRoot); never per proof.
 *
 * Not covered (null or a different root, so the relay stays refused): an
 * install converted to OpenClaw's release launcher (the entry names the
 * launcher, not the running release tree), a standalone runtime executable,
 * and a gateway whose module paths differ from the realpath'd tree (for
 * example `--preserve-symlinks` with a symlinked install path).
 */
export function resolveOpenClawInstallRoot(
  entry: unknown = process.argv[1],
  io: { realpath?: (p: string) => string | null; readFile?: (p: string) => string } = {},
): string | null {
  const posix = path.posix;
  const realpath = io.realpath ?? realpathOrNull;
  const readFile = io.readFile ?? readManifestNoFollow;
  try {
    if (typeof entry !== 'string' || entry === '' || !posix.isAbsolute(entry)) return null;
    const real = realpath(entry);
    if (typeof real !== 'string' || !posix.isAbsolute(real)) return null;
    let dir = posix.dirname(real);
    for (;;) {
      let text: string | undefined;
      try {
        text = readFile(posix.join(dir, 'package.json'));
      } catch (err) {
        if (!isErrno(err, 'ENOENT')) return null;
      }
      if (text !== undefined) {
        if (typeof text !== 'string') return null;
        const pkg: unknown = JSON.parse(text);
        if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg) || (pkg as { name?: unknown }).name !== 'openclaw') return null;
        return realpath(dir) === dir ? dir : null;
      }
      const parent = posix.dirname(dir);
      if (parent === dir) return null;
      dir = parent;
    }
  } catch {
    return null;
  }
}

type RootIo = { realpath?: (p: string) => string | null; readFile?: (p: string) => string };

/**
 * True when the IMMEDIATE host caller of register() — `frames[0]`; any
 * later entry is ignored — is a file directly in `<root>/dist/` of the
 * OpenClaw package at `<root>`:
 *   - an absolute, normalised Linux path whose realpath is itself;
 *   - `path.posix.dirname(f) === <root>/dist` exactly (not a subdirectory,
 *     so a package nested anywhere under dist/ never matches);
 *   - its own nearest manifest, by the same no-follow resolver, is `<root>`'s
 *     (`resolveOpenClawInstallRoot(f) === root`; a `<root>/dist/package.json`
 *     therefore refuses).
 * This checks V8's reported file name for that frame, not where the code
 * came from: a file name is not an attestation of origin, and other code in
 * the gateway process is already fully trusted (the same-process residual).
 */
function immediateCallerInRoot(root: string, frames: unknown, io: RootIo): boolean {
  if (!Array.isArray(frames) || frames.length === 0) return false;
  const f: unknown = frames[0];
  const posix = path.posix;
  const realpath = io.realpath ?? realpathOrNull;
  if (typeof f !== 'string' || !posix.isAbsolute(f) || posix.normalize(f) !== f) return false;
  if (posix.dirname(f) !== posix.join(root, 'dist')) return false;
  if (realpath(f) !== f) return false;
  return resolveOpenClawInstallRoot(f, io) === root;
}

/**
 * The relay exception's install root: the entry's install root
 * (resolveOpenClawInstallRoot), kept only when V8's reported file name for
 * the immediate host caller of the plugin's `register()` (`frames[0]`,
 * collected synchronously there) is canonical and directly in `<root>/dist/`
 * of that same OpenClaw package (immediateCallerInRoot). On OpenClaw
 * 2026.12.2 that caller is the registration dispatcher, runPluginRegistration
 * in dist/setup-registry-*.mjs, which calls the plugin's register function
 * itself (`e(i.api)`). Otherwise — no frame, a caller in another tree, in a
 * subdirectory of dist/ or in a nested package, or an entry that now
 * resolves to a different root — null. The entry and the caller must agree;
 * that agreement can only refuse. Not exported from the defence barrel.
 */
export function resolveLoadedOpenClawInstallRoot(frames: unknown, entry: unknown = process.argv[1], io: RootIo = {}): string | null {
  const root = resolveOpenClawInstallRoot(entry, io);
  if (root === null) return null;
  try {
    return immediateCallerInRoot(root, frames, io) ? root : null;
  } catch {
    return null;
  }
}

/** undefined: never captured; null: captured, not determinable. */
let capturedRoot: string | null | undefined;

/**
 * The memoised capture behind captureOpenClawInstallRoot, with the entry and
 * filesystem injectable for tests. Not exported from the defence barrel;
 * production goes through captureOpenClawInstallRoot (entry =
 * `process.argv[1]`). The first call wins, whatever later calls pass.
 */
export function captureOpenClawInstallRootFrom(frames: unknown, entry?: unknown, io?: RootIo): string | null {
  if (capturedRoot === undefined) {
    capturedRoot = resolveLoadedOpenClawInstallRoot(frames, entry === undefined ? process.argv[1] : entry, io ?? {});
  }
  return capturedRoot;
}

/**
 * Resolve this gateway's OpenClaw install root ONCE and keep it for the
 * process lifetime (resolveLoadedOpenClawInstallRoot: the entry's install
 * root, kept only when V8's reported file name for register()'s immediate
 * host caller is canonical and directly in `<root>/dist/` of that package).
 * The OpenClaw plugin calls this once the defence module has loaded, with
 * the caller it collected synchronously in its `register()`; a proof only
 * ever reads the captured value, so a later change to the entry symlink or
 * the tree on disk cannot move the root. If the entry changed between
 * gateway start and this call, the caller (collected earlier) no longer sits
 * in the tree the entry names, and the capture is null: the relay stays
 * refused. The first call wins; later calls return the captured value.
 * Takes only the frame list.
 */
export function captureOpenClawInstallRoot(frames: readonly string[]): string | null {
  return captureOpenClawInstallRootFrom(frames);
}

/** The captured root, or null when never captured (the relay is then not recognised). */
function capturedOpenClawInstallRoot(): string | null {
  return capturedRoot ?? null;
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
 * ruby, `node -e`, `node <some other script>` — is not a recognised Claude
 * CLI shape, whatever words its argv carries: the hop is `other`. Returns the
 * CLI's own argument tokens, or null for any other shape.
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
 * #854 r7: does this argv match one of the recognised Claude CLI launch
 * shapes (claudeArgs — the same recogniser, shape only: no option grammar
 * and no session option required)? Anything malformed: false.
 */
export function isClaudeLaunchShape(argv: unknown): boolean {
  if (!Array.isArray(argv) || argv.length === 0 || !argv.every((a) => typeof a === 'string')) return false;
  return claudeArgs(argv as string[]) !== null;
}

/**
 * #854 r8: the installed hook's harness walk (scripts/lib/harness-pid.mjs)
 * classifies a candidate whose parent is init (pid 1, or 0) from its RAW
 * `/proc/<pid>/cmdline` bytes, through the bridge's own lossless decoding
 * (splitCmdline: NUL-terminated, valid UTF-8, every position kept). True
 * only when that read is unambiguous — no empty position anywhere — and the
 * argv matches a recognised Claude CLI argv shape (claudeArgs). An
 * unterminated sample, invalid UTF-8, an empty slot or anything that is not
 * bytes: false, and the hook records the hold unverified (no pid).
 *
 * A match is an argv SHAPE, read as the kernel reports it now — not proof of
 * which executable runs, nor that it lives as long as the session: a process
 * running as the same user can present that shape (and the hook does not run
 * the bridge's option, session, uid, store or re-read checks). That is no
 * weaker than the walk before #854, which took any persistent ancestor.
 */
export function isClaudeLaunchCmdline(raw: unknown): boolean {
  if (!ArrayBuffer.isView(raw)) return false;
  const bytes = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);
  const argv = splitCmdline(bytes);
  if (!argv || argv.length === 0 || argv.some((a) => a === '')) return false;
  return claudeArgs(argv) !== null;
}

/**
 * The supported option grammar of the BINDING-CAPABLE Claude CLI launch
 * shapes OpenClaw 2026.12.2's `claude-cli` backend generates — every option,
 * with its arity, that can appear on a CLI child it starts as a bound
 * session, on either launch path (a grammar, not the exact invocation:
 * option order and most values are not checked):
 *   - the supervisor path: `buildCliArgs` (helpers-*.mjs) over the backend's
 *     `args`/`resumeArgs` (CLAUDE_CLI_DEFAULT_ARGS, cli-backend-*.mjs) after
 *     the bundle-MCP injection (`--strict-mcp-config --mcp-config <file>`,
 *     merged `--disallowedTools`; prompt-context-*.mjs), the skills plugin
 *     (`--plugin-dir <dir>`; prepare.runtime-*.mjs) and
 *     `resolveClaudeCliExecutionArgs` (cli-shared-*.mjs: `--setting-sources`,
 *     `--permission-mode`, `--effort`, `--fast-mode`, the restricted
 *     `--settings`/`--disable-slash-commands`/`--no-chrome`/`--tools`,
 *     `--exclude-dynamic-system-prompt-sections`), then `--model`,
 *     `--append-system-prompt-file` (`--system-prompt-file` for a compaction),
 *     `--session-id`, `--fork-session`, `--resume-session-at`;
 *   - the plugin (agent-turn) path: the same, rewritten by
 *     `prepareClaudeCliTransportArgs` (cli-runtime-args-*.mjs), which adds
 *     `--print --input-format --output-format --verbose
 *     --include-partial-messages --replay-user-messages
 *     --permission-prompt-tool --permission-mode --setting-sources --model`,
 *     `--tools`, `--allowedTools` and the session flag (`--session-id` or
 *     `--resume`).
 * Arity is the CLI's (commander): 0 takes no value; 1 takes the NEXT token
 * whatever it looks like; 'n' (variadic: `--mcp-config` and the tool lists,
 * as OpenClaw itself treats them — NODE_CLI_OMIT_VARIADIC_ARGS,
 * execute.runtime-*.mjs) takes the next token and then every following token
 * that is not option-like. The backend generates no positional (the prompt
 * goes over stdin; `@` images are not argv). Not included, by design: the
 * isolated side-question rewrite (resolveClaudeCliSideQuestionExecutionArgs:
 * `--safe-mode`, `--no-session-persistence`, `--max-turns`, …) — such a run
 * strips the session flag and persists nothing, so it never binds a session
 * this bridge could re-enter; it is refused.
 */
type Arity = 0 | 1 | 'n';
const CLAUDE_GENERATED_OPTIONS: ReadonlyMap<string, Arity> = new Map<string, Arity>([
  ['-p', 0], ['--print', 0], ['--verbose', 0], ['--include-partial-messages', 0], ['--replay-user-messages', 0],
  ['--strict-mcp-config', 0], ['--fork-session', 0], ['--disable-slash-commands', 0], ['--no-chrome', 0],
  ['--exclude-dynamic-system-prompt-sections', 0],
  ['--output-format', 1], ['--input-format', 1], ['--setting-sources', 1], ['--permission-mode', 1],
  ['--permission-prompt-tool', 1], ['--model', 1], ['--append-system-prompt-file', 1], ['--system-prompt-file', 1],
  ['--settings', 1], ['--effort', 1], ['--fast-mode', 1], ['--resume-session-at', 1], ['--plugin-dir', 1],
  ['--session-id', 1], ['--resume', 1], ['-r', 1],
  ['--allowedTools', 'n'], ['--allowed-tools', 'n'], ['--disallowedTools', 'n'], ['--tools', 'n'], ['--mcp-config', 'n'],
]);

/** commander's "looks like an option" (ends a variadic value list). */
const optionLike = (t: string) => t.length > 1 && t.startsWith('-');

/** An id as an option value: a non-empty token, not itself an option, no padding. */
const validIdToken = (v: string | undefined): v is string =>
  typeof v === 'string' && v !== '' && !v.startsWith('-') && v === v.trim();

/**
 * Claude session ids a hop names (one entry per session OPTION, so a repeated
 * option counts twice), and whether it forks. Null: the hop is not a
 * recognised Claude CLI shape (claudeArgs). `bad`: the argv is not entirely
 * the supported grammar — every token must be consumed by an option of
 * CLAUDE_GENERATED_OPTIONS with its exact arity (`--opt=value` only for a
 * long option that takes a value), and anything else ANYWHERE (an unknown
 * option, `--`, a flag given a value, a missing value, a token no option
 * consumes) makes the whole hop bad, before or after the session flag. A
 * session flag whose value is empty, padded or option-like is bad too.
 */
function claudeSessionArgs(argv: string[]): { ids: string[]; fork: boolean; bad: boolean } | null {
  const tokens = claudeArgs(argv);
  if (!tokens) return null;
  const ids: string[] = [];
  let fork = false;
  const bad = () => ({ ids, fork, bad: true });
  for (let i = 0; i < tokens.length; i++) {
    const arg = tokens[i];
    const eq = arg.startsWith('--') ? arg.indexOf('=') : -1;
    const inline = eq > 2;
    const name = inline ? arg.slice(0, eq) : arg;
    const arity = CLAUDE_GENERATED_OPTIONS.get(name);
    if (arity === undefined || (inline && arity === 0)) return bad();
    let value: string | undefined;
    if (inline) value = arg.slice(eq + 1);
    else if (arity !== 0) {
      if (i + 1 >= tokens.length) return bad();
      value = tokens[++i];
      if (arity === 'n') while (i + 1 < tokens.length && !optionLike(tokens[i + 1])) i++;
    }
    if (SESSION_FLAGS.includes(name)) {
      if (!validIdToken(value)) return bad();
      ids.push(value);
    }
    if (name === '--fork-session') fork = true;
  }
  return { ids, fork, bad: false };
}

/** A hop on the path; `relay` is recorded only for relay hops (re-read by unchangedHops). */
type Hop = { pid: number; info: ProcessInfo; relay?: { exe: ExeIdentity; script: string } };
type LaunchChain =
  | { kind: 'launched'; as: string; hops: Hop[]; gateway?: ExeIdentity }
  | { kind: 'fork' }
  | { kind: 'not-launched' }
  | { kind: 'unreadable' }
  | { kind: 'reused' }
  | { kind: 'foreign-owner' };

/**
 * The launch-chain rule (header, rule 1): does `pid`'s CURRENT path to
 * `gatewayPid`, as /proc shows it now, show exactly one Claude session, and
 * which one? (A sampled observation, not proof of who started the process.)
 *
 *   - the path does not reach the gateway within MAX_LAUNCH_CHAIN processes
 *     (or reaches pid 1 first): not-launched — not shown as this gateway's
 *     CLI child;
 *   - a hop on the path names no session (as its own argv tokens), has two
 *     session options, or names a different one than another hop:
 *     not-launched. This is
 *     `other`, not `unproven`, on purpose: the claude-cli backend puts the
 *     flag on every CLI child it starts, so such a hop does not show that
 *     session — an agent's shell, another session's claude, a process one
 *     of them spawned. Saying "unproven" would tell the caller the hold "may
 *     be its own" about a process whose path shows something else. Both
 *     refuse.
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
 * (interpreter options before the script) and is refused. So is a hop whose
 * argv is not entirely the supported grammar (claudeSessionArgs `bad`): with
 * an option the grammar does not know, the parse cannot say which tokens are
 * options, so it is not the argv the backend generates.
 *
 * Only when this rule says not-launched is OpenClaw's relay path considered
 * (relayLaunchChain, below), over the processes this walk already sampled:
 * every other result — and every relay shape outside that recogniser's
 * envelope, including relay evidence that cannot be read — stands exactly as
 * this rule gives it.
 */
function launchChain(
  pid: number, gatewayPid: number, read: ReadProcess, holderStart: number, uid: number,
  relay: RelayEvidence, platform: NodeJS.Platform,
): LaunchChain {
  // The direct rule reads through a pass-through that only records what it
  // read; the relay recogniser reuses those samples (one observation of each
  // process, and no extra reads when the direct rule already decided).
  const sampled = new Map<number, ProcessInfo | null>();
  const recording: ReadProcess = (p) => {
    const info = read(p);
    sampled.set(p, info);
    return info;
  };
  const direct = directLaunchChain(pid, gatewayPid, recording, holderStart, uid);
  if (direct.kind !== 'not-launched') return direct;
  const once: ReadProcess = (p) => (sampled.has(p) ? (sampled.get(p) ?? null) : read(p));
  return relayLaunchChain(pid, gatewayPid, once, holderStart, uid, relay, platform) ?? direct;
}

/** The host evidence only the relay recogniser reads. */
interface RelayEvidence {
  /** The gateway's captured OpenClaw install root, or null (captureOpenClawInstallRoot). */
  root: () => string | null;
  /** `/proc/<pid>/exe`: link text and running-file identity, or null. */
  exe: (pid: number) => ExeIdentity | null;
  /** The identity of the file a path names, or null. */
  stat: (p: string) => FileIdentity | null;
  realpath: (p: string) => string | null;
}

/**
 * The gateway's own executable, positively identified: its `/proc/<gw>/exe`
 * reading is usable (absolute, not ` (deleted)`), that path P is canonical
 * (realpath(P) === P), and the file at P is the very file the gateway runs
 * (same device and inode). Null otherwise.
 */
function gatewayExecutable(gatewayPid: number, ev: RelayEvidence): ExeIdentity | null {
  const gw = ev.exe(gatewayPid);
  if (!usableExe(gw) || ev.realpath(gw.path) !== gw.path) return null;
  const file = ev.stat(gw.path);
  return validIdentity(file) && sameFile(file, gw) ? gw : null;
}

/**
 * OpenClaw's relay path (owner decision, 5 Dec): positive identification
 * only — exact argv equality, the gateway's own executable file, exact
 * parent pid — never "not a known-bad shape". Linux only.
 *
 * When OpenClaw 2026.12.2 uses it: createChildAdapter (dist/child-*.mjs)
 * takes the relay off Windows when the spawn has no owned worker and either
 * asks to own its process tree (`ownProcessTree`: the Claude CLI transport,
 * createClaudeCliProcessOwner → createOwnedStdioProcess, always does) or the
 * gateway runs as a managed service (`OPENCLAW_SERVICE_MARKER`, set in the
 * service environment). Launches outside the relay (e.g. the supervisor path
 * of a foreground gateway) are left to the direct rule, with nothing assumed
 * about their topology: that route can still go through the spawn broker
 * (spawnProcess in dist/spawn-utils-*.mjs).
 *
 * Returns null (the direct rule's not-launched stands, so the proof is
 * `other`) unless ALL of this holds:
 *   - the holder passes every per-hop check of the direct rule: readable,
 *     its recorded start time, this gateway's user (all four uids), a
 *     recognised Claude CLI shape whose whole argv is the supported grammar
 *     with exactly ONE session option;
 *   - the gateway's executable is positively identified (gatewayExecutable:
 *     path P, canonical, the running file);
 *   - the holder's parent A is the anchor: argv EXACTLY two tokens,
 *     `[P, <root>/dist/process/supervisor/service-child-group-anchor.js]`,
 *     the second absolute, string-equal to the path computed from the
 *     captured install root, with that same path as its realpath;
 *     `/proc/<A>/exe` reads P (not deleted) and is the same file (device and
 *     inode) as the gateway's; and A runs as this gateway's user;
 *   - A's parent is the gateway, OR A's parent B is the spawn broker (the
 *     same rules, `<root>/dist/process/spawn-broker/worker.js`) and B's
 *     parent is the gateway. Nothing else: not two brokers, not an anchor
 *     under an anchor, not a broker without an anchor, not a launcher or a
 *     shell between the anchor and the CLI;
 *   - the install root was captured and determined (captureOpenClawInstallRoot:
 *     the entry's install root, kept only when V8's reported file name for
 *     register()'s immediate host caller is canonical and directly in
 *     `<root>/dist/` of that package); when it was not, the relay path is
 *     not recognised.
 * Any read failure on that evidence gives null too, so unreadable
 * relay-only evidence (the root, an executable, a script realpath, the
 * broker's process row) refuses exactly as before (`other`). The holder's and
 * the anchor's process rows are read by the direct rule first: either
 * unreadable is the direct rule's `unreadable` (unproven), unchanged. A holder that forks gives
 * `fork`, as on the direct path. Every hop (holder, anchor, broker) joins
 * `hops`, the relay hops with their executable identity and script path,
 * and the chain carries the gateway's executable, so unchangedHops re-reads
 * every one of those qualifiers after the store reads. Nothing an
 * environment variable, plugin config or user-writable file says selects or
 * widens these paths: the root comes from the gateway's own entry script,
 * must agree with register()'s immediate host caller (a canonical file name
 * directly in `<root>/dist/` of that package), is captured once, and the
 * package.json found there can only confirm it (name `openclaw`), never
 * point elsewhere. Linux paths only (path.posix).
 *
 * Same-user caveat (the residual accepted on 2 Dec): argv is self-reported,
 * so a process running as the gateway's user can present these argv shapes
 * under the gateway; it could equally rewrite the lease file directly. And
 * the anchor is a Linux child subreaper (see RELAY_ANCHOR_SCRIPT): a
 * descendant of the CLI that loses its parent becomes the anchor's direct
 * child, so being the anchor's child does not mean the anchor spawned it.
 * Unlike the direct rule, the relay hop does not keep agent-run processes out
 * of the holder's position; that rests on the same residual (such a process
 * would also have to be the recorded holder).
 */
function relayLaunchChain(
  pid: number, gatewayPid: number, read: ReadProcess, holderStart: number, uid: number,
  ev: RelayEvidence, platform: NodeJS.Platform,
): LaunchChain | null {
  if (platform !== 'linux') return null;
  if (!validPid(gatewayPid) || pid === gatewayPid) return null;
  const holder = read(pid);
  if (!holder || !Array.isArray(holder.argv) || !Array.isArray(holder.uids) || holder.uids.length === 0) return null;
  if (holder.start !== holderStart || !holder.uids.every((u) => u === uid)) return null;
  const parsed = claudeSessionArgs(holder.argv);
  if (!parsed || parsed.bad || parsed.ids.length !== 1) return null;

  const anchorPid = holder.ppid;
  if (!validPid(anchorPid) || anchorPid === gatewayPid) return null;
  const anchor = relayHop(anchorPid, RELAY_ANCHOR_SCRIPT, gatewayPid, read, uid, ev);
  if (!anchor) return null;
  const hops: Hop[] = [{ pid, info: holder }, anchor];
  if (anchor.info.ppid !== gatewayPid) {
    const brokerPid = anchor.info.ppid;
    if (!validPid(brokerPid) || brokerPid === anchorPid || brokerPid === pid) return null;
    const broker = relayHop(brokerPid, RELAY_BROKER_SCRIPT, gatewayPid, read, uid, ev);
    if (!broker || broker.info.ppid !== gatewayPid) return null;
    hops.push(broker);
  }
  const gateway = gatewayExecutable(gatewayPid, ev);
  if (!gateway) return null;
  if (parsed.fork) return { kind: 'fork' };
  return { kind: 'launched', as: parsed.ids[0], hops, gateway };
}

/** The relay script path for this root, or null when the root is not a clean absolute Linux path. */
function relayScriptPath(root: string | null, script: readonly string[]): string | null {
  const posix = path.posix;
  if (typeof root !== 'string' || !posix.isAbsolute(root) || posix.normalize(root) !== root
    || (root.length > 1 && root.endsWith('/'))) return null;
  return posix.join(root, ...script);
}

/** One relay hop (anchor or broker) by exact identification, or null. */
function relayHop(
  pid: number, script: readonly string[], gatewayPid: number, read: ReadProcess, uid: number, ev: RelayEvidence,
): Hop | null {
  if (pid === gatewayPid) return null;
  const info = read(pid);
  if (!info || !Array.isArray(info.argv) || !Array.isArray(info.uids) || info.uids.length === 0) return null;
  if (!info.uids.every((u) => u === uid)) return null;
  if (info.argv.length !== 2) return null;
  const [node, entry] = info.argv;
  const expected = relayScriptPath(ev.root(), script);
  if (!expected) return null;
  if (typeof entry !== 'string' || !path.posix.isAbsolute(entry) || entry !== expected) return null;
  if (ev.realpath(entry) !== expected) return null;
  const gateway = gatewayExecutable(gatewayPid, ev);
  if (!gateway || node !== gateway.path) return null;
  const exe = ev.exe(pid);
  if (!usableExe(exe) || exe.path !== gateway.path || !sameFile(exe, gateway)) return null;
  return { pid, info, relay: { exe, script: expected } };
}

/** The direct launch-chain rule (launchChain's header), unchanged since 2 Dec. */
function directLaunchChain(pid: number, gatewayPid: number, read: ReadProcess, holderStart: number, uid: number): LaunchChain {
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
    // Exactly ONE session option per hop (a repeated option, even naming the
    // same id, is not what the backend generates).
    if (parsed.bad || parsed.ids.length !== 1) return { kind: 'not-launched' };
    named.add(parsed.ids[0]);
    if (parsed.fork) fork = true;
  }
  if (named.size !== 1) return { kind: 'not-launched' };
  if (fork) return { kind: 'fork' };
  return { kind: 'launched', as: [...named][0], hops: chain };
}

/**
 * The launch path is a CURRENT observation, not historical provenance, and
 * the store reads are asynchronous. Before `same` is returned every hop is
 * read again: the same parent, argv, uids and start time, or the proof
 * fails. For the relay path every mutable qualifier is re-established too,
 * freshly (never from the walk's memo): each relay hop's executable (link
 * text and running-file identity), each relay script's realpath, and the
 * gateway's own executable by the full gatewayExecutable check (usable link
 * text, realpath(P) === P, stat(P) the running file), which must then give
 * the path and identity the walk saw.
 */
function unchangedHops(
  hops: Hop[], read: ReadProcess, fresh: RelayEvidence, gatewayPid: number, gateway: ExeIdentity | undefined,
): boolean {
  const same = (a: unknown[], b: unknown[]) => a.length === b.length && a.every((v, i) => v === b[i]);
  const rows = hops.every(({ pid, info, relay }) => {
    const now = read(pid);
    if (!now || !Array.isArray(now.argv) || !Array.isArray(now.uids)
      || now.ppid !== info.ppid || now.start !== info.start || !same(now.argv, info.argv) || !same(now.uids, info.uids)) return false;
    if (!relay) return true;
    const exe = fresh.exe(pid);
    return usableExe(exe) && exe.path === relay.exe.path && sameFile(exe, relay.exe) && fresh.realpath(relay.script) === relay.script;
  });
  if (!rows) return false;
  if (!hops.some((h) => h.relay)) return true;
  if (!gateway) return false;
  // The whole gatewayExecutable check again, on fresh readers: a usable
  // /proc/<gw>/exe, realpath(P) === P, stat(P) the running file — then the
  // same path and identity the walk saw. Any failed read or change: false.
  const gw = gatewayExecutable(gatewayPid, fresh);
  return gw !== null && gw.path === gateway.path && sameFile(gw, gateway);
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
  | { kind: 'legacy' }         // named only in a legacy field (cliSessionIds alone, claudeCliSessionId): no structured binding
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
const LEGACY = "this session's record names that CLI session only in a legacy field, without the structured binding this check requires";
const PATH_CHANGED = "the holder's launch path changed while it was being checked";

/** A reader that never throws (a throw reads as null). */
function guarded<A, R>(f: (a: A) => R | null | undefined): (a: A) => R | null {
  return (a: A) => {
    try {
      return f(a) ?? null;
    } catch {
      return null;
    }
  };
}

/**
 * The relay evidence readers for one proof, unmemoised (each call reads the
 * host afresh): what unchangedHops re-reads with.
 */
function relayReaders(input: CrossPlaneProofInput, platform: NodeJS.Platform): RelayEvidence {
  const exe = guarded<number, ExeIdentity>(input.exeIdentity ?? ((p: number) => readExeIdentity(p, platform)));
  const stat = guarded<string, FileIdentity>(input.statFile ?? statIdentityOrNull);
  const realpath = guarded<string, string>(input.realpath ?? realpathOrNull);
  const root = guarded<void, string>(() => (input.openclawRoot ?? capturedOpenClawInstallRoot)());
  return {
    root: () => { const r = root(undefined); return typeof r === 'string' ? r : null; },
    exe: (pid) => { const e = exe(pid); return validIdentity(e) ? (e as ExeIdentity) : null; },
    stat: (p) => { const f = stat(p); return validIdentity(f) ? f : null; },
    realpath: (p) => { const r = realpath(p); return typeof r === 'string' ? r : null; },
  };
}

/**
 * The walk's view of the same readers: the root and each executable are read
 * at most once while the path is walked (a single observation).
 */
function memoised(fresh: RelayEvidence): RelayEvidence {
  let root: string | null | undefined;
  const exes = new Map<number, ExeIdentity | null>();
  return {
    root: () => (root === undefined ? (root = fresh.root()) : root),
    exe: (pid) => {
      if (!exes.has(pid)) exes.set(pid, fresh.exe(pid));
      return exes.get(pid) ?? null;
    },
    stat: fresh.stat,
    realpath: fresh.realpath,
  };
}

export async function proveCrossPlaneHolder(input: CrossPlaneProofInput): Promise<CrossPlaneProof> {
  try {
    const { held, host } = input;
    if (!held || typeof held.holder !== 'string' || !SESSION_KEY_RE.test(held.holder)) return OTHER;
    // A writer that could not identify its holder records NO pid on purpose
    // (PID_UNVERIFIED): say that, before the absent pid reads as "not a CLI
    // child".
    if (held.pidNs === PID_UNVERIFIED) return unproven("the hold's writer could not identify its long-lived holder process");
    if (!validPid(held.pid)) return OTHER;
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

    // 1. The holder's path to this gateway currently shows one Claude session
    //    (directly, or through OpenClaw's relay: relayLaunchChain).
    const gatewayPid = input.gatewayPid ?? process.pid;
    const fresh = relayReaders(input, platform);
    const chain = launchChain(pid, gatewayPid, read, held.pidStart, uid, memoised(fresh), platform);
    if (chain.kind === 'not-launched') return OTHER;
    if (chain.kind === 'unreadable') return unproven('the holder process could not be read');
    if (chain.kind === 'reused') return unproven('the holder pid no longer names the process that took the hold');
    if (chain.kind === 'foreign-owner') return unproven("a process on the holder's launch path runs as another user");
    if (chain.kind === 'fork') return unproven('it is a forked CLI session, whose new id the host has not recorded yet');
    const launchedAs = chain.as;
    let matches = false;
    try { matches = input.keyFor(launchedAs) === held.holder; } catch { matches = false; }
    // The process currently shows a session whose key is not the holder: the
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
    // This session is bound, live, to a DIFFERENT CLI session: the holder
    // shows one this session is not.
    if (live.id !== launchedAs) return OTHER;

    // 2b. The agent's rows AS RETURNED, each validated: the caller's own row
    //     must appear exactly once and pass the SAME checks as 2a (the store
    //     may have changed between the reads: a reset, a pending fork, an id
    //     kept only in a historical field), and no OTHER returned row may
    //     name the same CLI session (a fork copies its parent's id until its
    //     own first run settles). A returned row that is malformed or missing
    //     fields makes uniqueness unknowable: inconclusive, never "names
    //     nothing". This is per-agent uniqueness over returned rows, not a
    //     complete snapshot: OpenClaw 2026.12.2's listing drops rows it
    //     cannot decode without saying so, and no plugin API reports that
    //     (known-limit test).
    //
    //     This lists the CALLER's agent store only (agentId). A duplicate
    //     binding in another agent's store is not seen by this check, and the
    //     host can legitimately produce one: its ordinary create-session path
    //     resolves the parent and the destination agent separately and can
    //     copy the parent's binding into a pending fork elsewhere. A caller
    //     that is itself the pending fork still refuses (2a, stale). Listing
    //     every agent's store would multiply the cost bounded above.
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
    //    hop whose parent, argv, uids or start time changed meanwhile (or
    //    that is gone) is not the process that was checked. The evidence
    //    changed under the proof, so it settles nothing either way: unproven
    //    (a refusal that does not blame another session).
    if (!unchangedHops(chain.hops, read, fresh, gatewayPid, chain.gateway)) return unproven(PATH_CHANGED);
    return { verdict: 'same', holder: held.holder };
  } catch {
    return unproven('the host evidence could not be evaluated');
  }
}
