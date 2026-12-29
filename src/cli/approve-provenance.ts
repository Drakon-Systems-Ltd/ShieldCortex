/**
 * Operator provenance for `shieldcortex approve` (#502).
 *
 * ## The hole
 *
 * The approve gate was `stdin.isTTY && stdout.isTTY`. That answers "is there a
 * terminal device" — not "is there a human". `script -qec '…' /dev/null`,
 * `expect`, `unbuffer`, `python -c 'import pty; pty.spawn(…)'` all hand a real
 * pseudo-terminal to a child, so an agent with a shell tool could mint its own
 * one-shot approval and then run the command it was just refused. The TTY was
 * the whole gate, and a pty is one syscall away.
 *
 * ## What this checks instead
 *
 * Two independent questions, both of which must come back clean:
 *
 *   1. **Environment.** Every agent host we integrate with stamps its child
 *      environment (`CLAUDECODE`, `HERMES_SESSION_ID`, `OPENCLAW_SHELL`,
 *      `OPENCLAW_AGENT_ID`, `CODEX_*`, …). A pty wrapper inherits that
 *      environment. If any of those CHILD MARKERS is present, this process was
 *      launched by an agent, whatever device is on fd 0. Any `OPENCLAW_*`
 *      name counts as a child marker unless it is on the short config-export
 *      list below: unknown names still refuse.
 *
 *      **Config exports (#815 C).** A login profile can legitimately export
 *      OpenClaw's own config locations (`OPENCLAW_HOME`, `OPENCLAW_STATE_DIR`,
 *      `OPENCLAW_CONFIG_PATH`, `OPENCLAW_PROFILE`), so the owner's own shell
 *      carries them. They tell an owner from an agent in neither direction:
 *      what marks an agent child is its child markers and its ancestry, and
 *      an agent able to strip its child markers can strip these as well. So
 *      the scan skips them and NOTHING else reads the environment: an
 *      environment whose only `OPENCLAW_*` names are config exports gets
 *      exactly the verdict it would get with them unset. (A first cut made
 *      them switch on extra ancestry refusals; those refused owners on ash,
 *      inside a sudo PTY and on WSL, while an agent could skip them by
 *      unsetting the exports.) The cost is the env-only residual: on a
 *      platform whose tree is not read at all (Windows, FreeBSD; see
 *      {@link operatorProvenance}), an OpenClaw descendant that carries the
 *      exports but no child marker is no longer refused on the exports alone.
 *
 *   2. **Process ancestry.** Walk from this process to the session leader and
 *      on to PID 1. Refuse if the session leader is a pty *tool* rather than a
 *      shell (`script`, `expect`, `unbuffer`, `socat`, an interpreter that
 *      just called `pty.spawn`), or if ANY ancestor is a known agent process
 *      (`claude`, `openclaw`, `hermes`, `codex`, …). A human's `approve` lives
 *      in a session whose leader is a login shell; the agent's cannot, because
 *      the agent's shell tool is a descendant of the agent.
 *
 * `env -i` defeats (1); (2) still sees the ancestry. `setsid -f` re-parents
 * to init and defeats (2)'s agent-ancestor half. If it detaches BEFORE
 * allocating a pty, the thing that then allocates one becomes the session
 * leader or its parent, which (2) refuses. If it detaches AFTER — allocate
 * with `script`, then `setsid -f` a child that keeps the inherited fds —
 * the child still passes `isTTY` but has NO controlling terminal
 * (`setsid` drops it; fds are not the same thing). A human's shell always
 * has one, so:
 *
 *   3. **Controlling terminal.** `/proc/self/stat` tty_nr must be non-zero
 *      (`ps -o tty=` not `??` on macOS). Checked before the walk.
 *
 * None of this is a cryptographic boundary. Together they turn "one syscall"
 * into "forge a login shell's ancestry AND acquire a controlling terminal
 * under a clean environment", which is the honest bar a same-UID control can
 * set. The OS-owned lock (#501) is where a stronger boundary lives; on a
 * locked host an operator can additionally pin approvals to the card (#143).
 *
 * ## Unknowns
 *
 * An unrecognised session-leader parent (a terminal emulator we have not
 * listed) is ALLOWED. Refusing unknowns would card every human on an
 * unfamiliar terminal, and a control that teaches operators to uninstall it
 * protects nobody. The refusal list is the known-bad set; the message names
 * what was seen so a false refusal is one bug report away from a fix.
 */

import { readFileSync, readdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { sanitiseDisplayField } from './term-ui.js';

// ── Signals ───────────────────────────────────────────

/**
 * Environment names that an agent host stamps on its children (CHILD
 * markers). Presence of ANY of these means "launched by an agent". Matched as
 * exact names or prefixes (a trailing `_` marks a prefix).
 *
 * `OPENCLAW_` stays a prefix on purpose: OpenClaw sets `OPENCLAW_SHELL=exec`
 * on every exec-tool child, and ShieldCortex's own hooks treat
 * `OPENCLAW_AGENT_ID`, `OPENCLAW_SESSION_ID` and `OPENCLAW_PARENT_PID` as
 * proof of an agent child. Only the exact names in
 * {@link OPENCLAW_CONFIG_EXPORTS} are carved out; any other `OPENCLAW_*`
 * name, including ones OpenClaw adds later, is still a hard refusal.
 */
export const AGENT_ENV_MARKERS: readonly string[] = [
  'CLAUDECODE',
  'CLAUDE_CODE_',
  'HERMES_SESSION_',
  'HERMES_SUPERVISED_CHILD',
  'OPENCLAW_',
  'CLAWDBOT_',
  'CODEX_SANDBOX',
  'CODEX_THREAD_ID',
  'CURSOR_AGENT',
  'AIDER_',
  'GEMINI_CLI',
  'COPILOT_AGENT',
];

/**
 * OpenClaw config exports (#815 C): exact names a human's login profile may
 * carry to point OpenClaw at its home, state, config file or profile, or to
 * set how it starts (`OPENCLAW_NO_RESPAWN`). They are OpenClaw's own settings.
 * The environment scan skips them and they change no verdict (see
 * {@link operatorProvenance}); every other name is still looked at.
 * Exact match only, never a prefix.
 */
export const OPENCLAW_CONFIG_EXPORTS: readonly string[] = [
  'OPENCLAW_HOME',
  'OPENCLAW_STATE_DIR',
  'OPENCLAW_CONFIG_PATH',
  'OPENCLAW_PROFILE',
  'OPENCLAW_NO_RESPAWN',
];

/**
 * Process names (`comm`) of agent hosts. Any ancestor matching one of these
 * means this process is a descendant of an agent's tool call. Matched on the
 * basename, case-insensitively, as a whole name.
 */
export const AGENT_PROCESS_NAMES: readonly string[] = [
  'claude', 'claude-code',
  'openclaw', 'clawdbot',
  'hermes',
  'codex',
  'aider',
  'gemini',
  'cursor-agent',
  'copilot',
];

/**
 * Session leaders that are pty TOOLS, not shells. A human's interactive
 * session is led by a shell; these lead an agent's synthetic one.
 */
export const PTY_TOOL_NAMES: readonly string[] = [
  'script', 'scriptlive', 'scriptreplay',
  'expect', 'unbuffer', 'autoexpect',
  'socat', 'empty',
  'pty', 'ptyspawn', 'forkpty',
];

/**
 * Interpreters that, when they are the PARENT of the session leader, almost
 * certainly just called `pty.spawn` / `pty.fork` / `node-pty`. A human's shell
 * is spawned by a terminal provider, not by a bare interpreter.
 */
export const PTY_INTERPRETER_NAMES: readonly string[] = [
  'python', 'python3', 'python2',
  'node', 'nodejs', 'bun', 'deno',
  'perl', 'ruby', 'php',
];

/** Shells that a human's session is led by. An orphaned one (parent is init)
 *  is the shape of "daemonise, take a fresh pty, exec bash". */
export const SHELL_NAMES: readonly string[] = [
  'bash', 'sh', 'zsh', 'fish', 'dash', 'ksh', 'csh', 'tcsh',
];

/** Process names of init. A session leader whose parent is one of these was
 *  re-parented — the honest login path always has a terminal provider
 *  (sshd, login, tmux, gnome-terminal-server, …) as the leader's parent. */
export const INIT_NAMES: readonly string[] = [
  'systemd', 'init', 'systemd-init', 'launchd',
];

// ── Process tree ──────────────────────────────────────

export interface ProcInfo {
  pid: number;
  ppid: number;
  /** Session id (`sid`). */
  sid: number;
  /** Short executable name, as `/proc/<pid>/comm` or `ps -o comm=` basename. */
  comm: string;
  /** Controlling terminal device number; 0 when the process has none. */
  tty: number;
}

/** The injectable seam — tests hand in a synthetic tree. */
export interface ProvenanceSeam {
  /** Look up one process, or null if it no longer exists / cannot be read. */
  proc(pid: number): ProcInfo | null;
  pid: number;
  env: NodeJS.ProcessEnv;
  platform: NodeJS.Platform;
}

function basenameLower(s: string): string {
  const b = s.replace(/^.*[\\/]/, '').toLowerCase();
  // Strip a version suffix: python3.12 → python3 → python; node20 → node.
  return b.replace(/[\d.]+$/, '').replace(/-?$/, '') || b;
}

function nameIn(comm: string, list: readonly string[]): boolean {
  const b = basenameLower(comm);
  const raw = comm.replace(/^.*[\\/]/, '').toLowerCase();
  return list.includes(b) || list.includes(raw);
}

function readProcLinux(pid: number): ProcInfo | null {
  try {
    const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
    // comm may contain spaces/parens; it is wrapped in the LAST ')'.
    const close = stat.lastIndexOf(')');
    const open = stat.indexOf('(');
    const comm = stat.slice(open + 1, close);
    const rest = stat.slice(close + 2).split(' ');
    // fields after comm: state(0) ppid(1) pgrp(2) session(3) tty_nr(4)
    return { pid, ppid: Number(rest[1]), sid: Number(rest[3]), comm, tty: Number(rest[4]) };
  } catch {
    return null;
  }
}

/**
 * macOS has no session id we can read. `ps -o sess=` is a kernel session
 * pointer, not a pid, and on current releases it prints 0 for every process,
 * so the leader lookup never found one and every human's `approve` was
 * refused as `no-session-leader`.
 *
 * BSD ps does mark the leader: STAT carries `s`. A controlling terminal
 * belongs to exactly one session (XNU refuses TIOCSCTTY on a tty another
 * session owns, and clears the association on teardown), and `ps -t` selects
 * by controlling terminal, not by open descriptors. So the leader is the one
 * `s` process on our tty. None, more than one, or a query that fails all
 * yield sid 0, which the verdict refuses: discovery failing must never read
 * as a clean session.
 *
 * The evidence is read whole or not at all (#698). `ps -t <tty> -o pid=,stat=`
 * prints one `<pid> <stat>` row per process and no header, so any other
 * nonblank row means the table is not what we asked for — truncated, a
 * header, an extra column — and a leader picked from the rows that did parse
 * is a leader picked from partial evidence. Such a table yields 0. Only
 * formatting is ignored: blank lines, padding, a trailing CR.
 *
 * The same holds for a pid that appears twice. Without `-M` ps prints one
 * row per process, so two rows for one pid are two accounts of what that
 * process is; the table is rejected before election rather than deduplicated
 * or resolved first- or last-wins, whichever row carries the `s`.
 */
export function darwinSessionLeaderFromPs(lines: string): number {
  const leaders: number[] = [];
  const seen = new Set<number>();
  for (const line of lines.split('\n')) {
    if (line.trim() === '') continue;
    const m = /^\s*(\S+)\s+(\S+)\s*$/.exec(line);
    if (!m) return 0;
    const pid = parseDarwinPid(m[1]);
    const stat = parseDarwinStat(m[2]);
    if (pid === null || stat === null) return 0;
    if (seen.has(pid)) return 0;
    seen.add(pid);
    if (stat.leader) leaders.push(pid);
  }
  return leaders.length === 1 ? leaders[0] : 0;
}

/** A pid as ps prints it: decimal digits, no sign, no leading zero, never 0. */
function parseDarwinPid(field: string): number | null {
  if (!/^[1-9]\d*$/.test(field)) return null;
  const pid = Number(field);
  return Number.isSafeInteger(pid) ? pid : null;
}

/**
 * BSD `stat` as Apple's ps prints it, taken from the formatter rather than
 * the man page (apple-oss-distributions/adv_cmds, ps/print.c `state()` and
 * ps/tasks.c `mach_state_table[] = " RUSITH?"`; identical in adv_cmds-153
 * and main). One run-state character, then flags in the printer's fixed
 * order, each at most once:
 *
 *   run state  `T` stopped, `Z` zombie, else the task's state: `R` running,
 *              `U` uninterruptible, `S` sleeping, `I` idle, `H` halted, `?`
 *              task unreadable (the initial value, left when
 *              task_read_for_pid fails)
 *   `<` | `N`  nice below / above zero
 *   `X`        traced
 *   `E`        exiting (suppressed for zombies)
 *   `V`        vfork-suspended
 *   `L`        pages locked
 *   `s`        session leader
 *   `+`        foreground process group on its controlling terminal
 *
 * `H` and `?` are run states the man page omits; the `s` flag comes from
 * kinfo_proc, not the task, so a leader whose task cannot be read prints
 * `?s`. The man page's `>`, `A`, `S` and `W` are never printed. Only the
 * lowercase `s` marks a leader; anything outside this grammar is not a STAT
 * field `ps` produced, however many `s` characters it contains.
 */
const BSD_STAT = /^[HIRSTUZ?][<N]?X?E?V?L?(s)?\+?$/;

function parseDarwinStat(field: string): { leader: boolean } | null {
  const m = BSD_STAT.exec(field);
  return m === null ? null : { leader: m[1] !== undefined };
}

/** Runs `ps` with these args and returns stdout; throws on any failure. */
export type PsRunner = (args: string[]) => string;

/**
 * Absolute path and a fixed environment: neither PATH nor COLUMNS/locale from
 * the caller may shape the evidence. `-ww` keeps long command names whole.
 */
const runSystemPs: PsRunner = (args) =>
  execFileSync('/bin/ps', ['-ww', ...args], {
    encoding: 'utf8',
    timeout: 2000,
    env: { LC_ALL: 'C' },
    stdio: ['ignore', 'pipe', 'ignore'],
  });

/**
 * Darwin process reader over an injectable `ps`. The tty → leader lookup is
 * done at most once per tty per reader, so a long ancestry walk costs one
 * extra `ps`, not one per hop.
 */
export function makeDarwinProcReader(ps: PsRunner = runSystemPs): (pid: number) => ProcInfo | null {
  const leaderByTty = new Map<string, number>();
  const leaderOf = (ttyName: string): number => {
    const cached = leaderByTty.get(ttyName);
    if (cached !== undefined) return cached;
    let leader = 0;
    try {
      leader = darwinSessionLeaderFromPs(ps(['-t', ttyName, '-o', 'pid=,stat=']));
    } catch {
      leader = 0;
    }
    leaderByTty.set(ttyName, leader);
    return leader;
  };

  return (pid: number): ProcInfo | null => {
    let out: string;
    try {
      out = ps(['-o', 'ppid=,tty=,comm=', '-p', String(pid)]).trim();
    } catch {
      return null;
    }
    const m = /^\s*(\d+)\s+(\S+)\s+(.*)$/.exec(out);
    if (!m) return null;
    const ttyName = m[2];
    const tty = ttyName === '??' || ttyName === '-' ? 0 : 1;
    const sid = tty === 1 && /^[\w/.-]+$/.test(ttyName) ? leaderOf(ttyName) : 0;
    return { pid, ppid: Number(m[1]), sid, comm: m[3].trim(), tty };
  };
}

export function defaultProvenanceSeam(): ProvenanceSeam {
  const platform = process.platform;
  const linux = platform === 'linux' && (() => { try { readdirSync('/proc'); return true; } catch { return false; } })();
  return {
    pid: process.pid,
    env: process.env,
    platform,
    proc: linux ? readProcLinux : platform === 'darwin' ? makeDarwinProcReader() : () => null,
  };
}

/** Platforms whose process tree we know how to read; failing to read it there is a refusal, not a degrade. */
const TREE_PLATFORMS: readonly NodeJS.Platform[] = ['linux', 'darwin'];

// ── The verdict ───────────────────────────────────────

export type ProvenanceReason =
  | 'agent-environment'
  | 'agent-ancestor'
  | 'pty-tool-session-leader'
  | 'pty-interpreter-parent'
  | 'no-controlling-terminal'
  | 'pty-interpreter-leader'
  | 'no-session-leader'
  | 'orphaned-shell-leader'
  | 'process-tree-unreadable';

export interface ProvenanceVerdict {
  ok: boolean;
  reason: ProvenanceReason | null;
  /** Operator-facing sentence. Names what was seen; never a secret. */
  detail: string;
  /** The ancestry actually walked, leaf first, for the refusal message. */
  chain: string[];
}

const MAX_WALK = 64;

/**
 * Is this process plausibly a human at a terminal, and NOT a descendant of an
 * agent's tool call? Cheap; called at most once per command.
 *
 * On a platform with no readable process tree, only the environment half
 * runs — that is a weaker check and the verdict says so in `detail`.
 */
export function operatorProvenance(seam: ProvenanceSeam = defaultProvenanceSeam()): ProvenanceVerdict {
  // 1) Environment. Child markers refuse outright. Config exports are
  // skipped, and this loop is the only reader of the environment (#815 C).
  for (const name of Object.keys(seam.env)) {
    if (OPENCLAW_CONFIG_EXPORTS.includes(name)) continue;
    for (const marker of AGENT_ENV_MARKERS) {
      const hit = marker.endsWith('_') ? name.startsWith(marker) : name === marker;
      if (hit) {
        return {
          ok: false,
          reason: 'agent-environment',
          detail: `the environment carries ${name}, which an agent host sets on its children — this shell was launched by an agent, whatever device is on stdin.`,
          chain: [],
        };
      }
    }
  }

  // 2) Ancestry. Handed the tree and nothing else, so no environment name can
  // tighten or loosen it: config exports alone give exactly the verdict of
  // an environment without them (#815 C fix round 1).
  return ancestryProvenance({ pid: seam.pid, platform: seam.platform, proc: seam.proc });
}

/** The tree half of {@link operatorProvenance}. Never sees the environment. */
function ancestryProvenance(seam: Omit<ProvenanceSeam, 'env'>): ProvenanceVerdict {
  const self = seam.proc(seam.pid);
  const treePlatform = TREE_PLATFORMS.includes(seam.platform);
  if (!self) {
    // Where we know how to read the tree, failing to is not "nothing to see":
    // an agent that can make the read fail must not inherit the degrade.
    if (treePlatform) {
      return {
        ok: false,
        reason: 'process-tree-unreadable',
        detail: 'this process could not be inspected, so its ancestry cannot be checked — try again from a terminal you opened yourself.',
        chain: [],
      };
    }
    return {
      ok: true,
      reason: null,
      detail: 'process tree unreadable on this platform; environment check only.',
      chain: [],
    };
  }

  // A process can hold TTY file descriptors without a CONTROLLING terminal:
  // `setsid()` drops the controlling terminal but does not close inherited
  // fds. That is the shape of "allocate a pty with script, detach a child
  // that keeps the fds, let the launcher exit" — the chain then reads
  // node → systemd, every ancestry check passes, and isTTY is still true.
  // A human's interactive shell ALWAYS has a controlling terminal, so its
  // absence is decisive on its own. (GPT-6 review of #523, r1.)
  if (self.tty === 0) {
    return {
      ok: false,
      reason: 'no-controlling-terminal',
      detail: `this process has terminal file descriptors but no controlling terminal — the shape of a detached child that inherited a manufactured pty, not of a shell a human is typing into.`,
      chain: [self.comm],
    };
  }

  const chain: string[] = [];
  let cur: ProcInfo | null = self;

  // A hole in the middle of a walk, or a walk cut off at MAX_WALK, would let
  // everything above it go unchecked. Init (pid 1) is the only parent we
  // tolerate not reading.
  const unreadable = (what: string): ProvenanceVerdict => ({
    ok: false,
    reason: 'process-tree-unreadable',
    detail: `${what}, so the rest of the ancestry cannot be checked — try again from a terminal you opened yourself.`,
    chain,
  });

  let walkedToRoot = false;
  for (let i = 0; cur && i < MAX_WALK; i += 1) {
    chain.push(cur.comm);
    if (nameIn(cur.comm, AGENT_PROCESS_NAMES)) {
      return {
        ok: false,
        reason: 'agent-ancestor',
        detail: `an ancestor of this process is "${cur.comm}" (pid ${cur.pid}), an agent host — a human's terminal is never a child of the agent.`,
        chain,
      };
    }
    if (cur.ppid <= 0 || cur.ppid === cur.pid) { walkedToRoot = true; break; }
    const parentPid: number = cur.ppid;
    cur = seam.proc(parentPid);
    if (!cur) {
      if (treePlatform && parentPid > 1) return unreadable(`ancestor pid ${parentPid} could not be inspected`);
      walkedToRoot = true;
    }
  }
  if (treePlatform && !walkedToRoot) return unreadable(`the ancestry is deeper than ${MAX_WALK} processes`);

  // The session leader is the process whose pid === OUR sid. Look it up
  // DIRECTLY — not "the first ancestor that happens to lead some session".
  // GPT-6 r3, reproduced live: python takes a fresh pty as leader, then
  // double-forks the leaf so the leaf is adopted by init while KEEPING
  // python's sid. The parent chain is node → systemd; the old walk picked
  // systemd's session and never saw python. self.sid does.
  const leader: ProcInfo | null = self.sid > 0 ? seam.proc(self.sid) : null;
  if (leader === null) {
    return {
      ok: false,
      reason: 'no-session-leader',
      detail: `this process's session leader (pid ${self.sid}) is gone — an interactive login session's leader is the shell a human is typing into, and it outlives every command it runs.`,
      chain,
    };
  }
  if (!chain.includes(leader.comm)) chain.push(`[leader ${leader.comm}]`);
  const leaderParent: ProcInfo | null = leader.ppid > 0 ? seam.proc(leader.ppid) : null;
  if (nameIn(leader.comm, AGENT_PROCESS_NAMES)) {
    return {
      ok: false,
      reason: 'agent-ancestor',
      detail: `this session is led by "${leader.comm}" (pid ${leader.pid}), an agent host.`,
      chain,
    };
  }
  // GPT-6 r4: the recovered leader's PARENT was fetched and then only
  // checked against pty-tool / interpreter lists. An agent that spawns a
  // session-leading shell and then orphans the leaf is node to systemd in
  // the parent walk, bash via self.sid, and the agent is sitting on
  // leader.ppid unread. Walk that branch.
  {
    if (!leaderParent && treePlatform && leader.ppid > 1) {
      return unreadable(`the session leader's parent (pid ${leader.ppid}) could not be inspected`);
    }
    let up: ProcInfo | null = leaderParent;
    let leaderWalkedToRoot = up === null;
    for (let i = 0; up && i < MAX_WALK; i += 1) {
      if (nameIn(up.comm, AGENT_PROCESS_NAMES)) {
        return {
          ok: false,
          reason: 'agent-ancestor',
          detail: `this session's leader "${leader.comm}" (pid ${leader.pid}) is a descendant of "${up.comm}" (pid ${up.pid}), an agent host — a human's terminal is never a child of the agent.`,
          chain,
        };
      }
      if (up.ppid <= 0 || up.ppid === up.pid) { leaderWalkedToRoot = true; break; }
      const parentPid: number = up.ppid;
      up = seam.proc(parentPid);
      if (!up) {
        if (treePlatform && parentPid > 1) return unreadable(`ancestor pid ${parentPid} of the session leader could not be inspected`);
        leaderWalkedToRoot = true;
      }
    }
    if (treePlatform && !leaderWalkedToRoot) {
      return unreadable(`the session leader's ancestry is deeper than ${MAX_WALK} processes`);
    }
  }

  // `script -c` (and expect/unbuffer) fork the child shell into a NEW session
  // on the pty they allocated, so the leader is the shell and the tool is its
  // PARENT. Older/other tools stay leader themselves. Check both.
  if (nameIn(leader.comm, PTY_TOOL_NAMES)) {
    return {
      ok: false,
      reason: 'pty-tool-session-leader',
      detail: `this session is led by "${leader.comm}" (pid ${leader.pid}), a pseudo-terminal tool, not a login shell — the terminal on stdin was manufactured.`,
      chain,
    };
  }
  if (leaderParent && nameIn(leaderParent.comm, PTY_TOOL_NAMES)) {
    return {
      ok: false,
      reason: 'pty-tool-session-leader',
      detail: `this session's leader "${leader.comm}" (pid ${leader.pid}) was placed on its terminal by "${leaderParent.comm}" (pid ${leaderParent.pid}), a pseudo-terminal tool — the terminal on stdin was manufactured.`,
      chain,
    };
  }

  // `pty.spawn` shape: the leader IS a shell, but its parent is a bare
  // interpreter that forked+setsid'd it onto a fresh pty.
  if (leaderParent && nameIn(leaderParent.comm, PTY_INTERPRETER_NAMES)) {
    return {
      ok: false,
      reason: 'pty-interpreter-parent',
      detail: `this session's leader "${leader.comm}" (pid ${leader.pid}) was spawned directly by "${leaderParent.comm}" (pid ${leaderParent.pid}) — the shape of an interpreter allocating a pseudo-terminal, not of a terminal a human opened.`,
      chain,
    };
  }

  // GPT-6 r2: daemonise, openpty, TIOCSCTTY, keep the interpreter as leader
  // (or exec bash so the leader IS the shell and its parent is init). Live
  // on this box: node → python3 → systemd, isTTY true, tty_nr nonzero,
  // every earlier check passed. A human's leader-parent is sshd / login /
  // tmux / a terminal emulator, never init.
  if (nameIn(leader.comm, PTY_INTERPRETER_NAMES)) {
    return {
      ok: false,
      reason: 'pty-interpreter-leader',
      detail: `this session is led by "${leader.comm}" (pid ${leader.pid}), an interpreter, not a login shell — the shape of a process that allocated its own pseudo-terminal.`,
      chain,
    };
  }

  // macOS has no WSL-style console login. A human's leader always sits under
  // whatever owns the pty master: `login` under Terminal/iTerm, a shell under
  // `sshd-session`, a multiplexer or an editor. A leader whose parent is
  // launchd is "setsid, TIOCSCTTY on a fresh pty, exec, let the launcher
  // exit" — whatever it is named, since argv[0] (`-zsh`) is the caller's to pick.
  if (
    seam.platform === 'darwin' &&
    (leader.ppid === 1 || (leaderParent !== null && nameIn(leaderParent.comm, INIT_NAMES)))
  ) {
    return {
      ok: false,
      reason: 'orphaned-shell-leader',
      detail: `this session is led by "${leader.comm}" (pid ${leader.pid}) with launchd as its parent — no terminal app or SSH session owns it, which is the shape of a process that made its own terminal.`,
      chain,
    };
  }

  // Residual, not refused: a SHELL leader whose parent is init. That is
  // both "daemonise, openpty, exec bash" (GPT-6 r2) AND a WSL / console
  // login (bash's parent is init). Refusing it cards every WSL user.
  // Documented on the issue; the OS-owned lock (#501) is the next bar.
  // Also residual on every platform: a leader whose parent is a terminal
  // multiplexer (tmux, screen) or any provider we do not list. An agent can
  // start a detached tmux session and drop out of the tree; refusing
  // multiplexers would card every human who uses one.

  // Also not refused: a session leader that is not a shell we list (ash, nu,
  // pwsh, the sudo monitor that leads a sudo PTY). Only the known-bad shapes
  // above refuse, so a pass is the absence of those, not proof of a human.
  return {
    ok: true,
    reason: null,
    detail: 'interactive session with no agent marker, agent ancestor or manufactured terminal found; an unlisted terminal provider or a multiplexer is not refused, so this is not proof that a human opened the terminal.',
    chain,
  };
}

/**
 * One operator-facing paragraph for a refusal of `command`. The detail and the
 * ancestry carry process names, so both are cleaned for display.
 */
export function describeProvenanceRefusal(v: ProvenanceVerdict, command = 'shieldcortex approve'): string[] {
  const lines = [
    `${command} must be run by a human in a terminal the agent did not open.`,
    `Refusing: ${sanitiseDisplayField(v.detail)}`,
  ];
  if (v.chain.length) lines.push(`  ancestry: ${v.chain.map(sanitiseDisplayField).join(' ← ')}`);
  lines.push(
    '  If you are a person: log in with plain `ssh host` first, or open the terminal app on the machine itself, then run the command at that prompt.',
    "  A command given to ssh directly, or an editor's remote terminal, can be refused. An agent should ask its person to run it.",
  );
  return lines;
}
