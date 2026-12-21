import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { basename } from 'node:path';

const validPid = (pid) => Number.isInteger(pid) && pid > 1;
/** A parent link as the process table reports it: any pid, including 0 or 1. */
const parentLink = (ppid) => Number.isInteger(ppid) && ppid >= 0;

/**
 * Read only process-table ancestry, never an inherited environment hint.
 * A READABLE row is returned whatever its parent is — a process whose parent
 * is init (PID 1), or that was reparented there, is still a real, readable
 * candidate (#854 r6). Whether the walk may go on to that parent, and
 * whether such a candidate counts as the harness, is the walk's decision
 * (resolveHarnessHolder: it never steps to PID 1 or 0, and at that boundary
 * only a candidate whose argv matches a recognised Claude CLI shape is
 * evidence), not the reader's.
 *
 * `argv` is the legacy best-effort split (empty slots dropped, no
 * termination check) the walk has always used. On Linux the row also carries
 * `cmdline`: the RAW bytes of that same read, so the init-boundary check can
 * decode them losslessly (#854 r8) instead of trusting the lossy split.
 */
export function readAncestor(pid, readFile = readFileSync) {
  try {
    if (process.platform === 'linux') {
      const stat = String(readFile(`/proc/${pid}/stat`, 'utf8'));
      const end = stat.lastIndexOf(')');
      if (end < 0) return null;
      const ppid = Number(stat.slice(end + 2).split(/\s+/)[1]);
      const cmdline = Buffer.from(readFile(`/proc/${pid}/cmdline`));
      const argv = cmdline.toString('utf8').split('\0').filter(Boolean);
      return parentLink(ppid) && argv.length ? { ppid, argv, cmdline } : null;
    }
    const line = execFileSync('ps', ['-o', 'ppid=,args=', '-p', String(pid)], { encoding: 'utf8' }).trim();
    const match = line.match(/^(\d+)\s+(.+)$/);
    return match && parentLink(Number(match[1])) ? { ppid: Number(match[1]), argv: match[2].split(/\s+/) } : null;
  } catch {
    return null;
  }
}

export function isTransientAncestor(argv) {
  if (!Array.isArray(argv) || argv.length === 0) return false;
  const executable = basename(argv[0]);
  if (['sh', 'dash', 'bash', 'zsh', 'ash'].includes(executable)) {
    return argv.slice(1).some((arg) => /^-[a-zA-Z]*c[a-zA-Z]*$/.test(arg));
  }
  const isNode = /^(?:node|nodejs)(?:\.exe)?$/.test(executable);
  if (!isNode) return false;
  const hook = argv.indexOf('hook');
  return hook > 0 && argv[hook + 1] === 'pre-tool'
    && argv.slice(1, hook).some((arg) => /(?:^|\/)(?:shieldcortex|dist\/index\.js)$/.test(arg));
}

/** Walk from the hook's parent to the first persistent process. */
export function resolveHarnessPid(parentPid = process.ppid, read = readAncestor, maxHops = 8) {
  if (!validPid(parentPid)) return process.pid;
  let pid = parentPid;
  for (let hop = 0; hop < maxHops; hop++) {
    const ancestor = read(pid);
    if (!ancestor) return pid;
    if (!isTransientAncestor(ancestor.argv) || !validPid(ancestor.ppid)) return pid;
    pid = ancestor.ppid;
  }
  return pid;
}

/**
 * #854 (SF-1): is this process's /proc the one that indexes its OWN pid
 * namespace? The store's rule (session-lease-store procfsIndexesOwnPidNs):
 * the `NSpid:` line of /proc/self/status lists the pid at every level from
 * the procfs mount's namespace down to ours, so exactly ONE entry, equal to
 * process.pid, is our own view. Anything else (an ancestor namespace's
 * procfs, no NSpid line, an unreadable file) is not.
 */
export function procfsViewIsOwn(readStatus = () => readFileSync('/proc/self/status', 'utf8'), pid = process.pid) {
  try {
    const line = /^NSpid:[ \t]*(.*)$/m.exec(String(readStatus()));
    if (!line) return false;
    const ids = line[1].trim().split(/\s+/);
    return ids.length === 1 && /^\d+$/.test(ids[0]) && Number(ids[0]) === pid;
  } catch {
    return false;
  }
}

/**
 * #854 (SF-1): the harness pid the hook records as its lease holder, and
 * whether it is EVIDENCE. `pid` is exactly resolveHarnessPid's answer (the
 * hook's identity fallback keeps using it). `verified` is true only when
 * that answer can be trusted to name the long-lived harness:
 *   - off Linux: today's #553 walk (no namespaces; the store keeps legacy
 *     liveness) — true;
 *   - on Linux, only when this process's procfs is its own pid namespace's
 *     (procfsViewIsOwn) AND the walk stopped at a readable, persistent
 *     (non-transient) ancestor, AND — at the init boundary, where that
 *     ancestor's parent is PID 1 (or 0: a parent outside this namespace) —
 *     the ancestor's argv MATCHES a recognised Claude CLI argv shape:
 *     `isHarness(cmdline)` over the RAW `/proc/<pid>/cmdline` bytes of the
 *     same read, which the hook supplies as the cross-plane module's
 *     isClaudeLaunchCmdline (the bridge's lossless decoding, splitCmdline,
 *     then its claudeArgs shape). An ambiguous read — an empty slot, an
 *     unterminated sample, invalid UTF-8, no raw bytes at all — does not
 *     match. A match is a shape, not proof of the executable or of its
 *     lifetime: a process running as the same user can present it and be
 *     taken for the harness (no weaker than the walk before #854, which took
 *     any persistent ancestor). Not being on the transient list is not a
 *     match: at that boundary a shell
 *     wrapper the list does not know (`fish -c`), the hook launcher under a
 *     versioned node name, or any unknown program may be a short-lived
 *     child of a long-running PID 1, and its exit says nothing about the
 *     session. Without a recogniser (an older dist), nothing at the boundary
 *     is identified. Away from the boundary the walk is unchanged. The walk
 *     never steps to PID 1 (or 0) itself. A view of another namespace's
 *     numbering, an ancestor that cannot be read, a TRANSIENT one (a shell's
 *     `-c`, the hook launcher) with no usable next hop, or a walk that ran
 *     out of hops: the harness cannot be identified — false, and the caller
 *     must not record the pid as reapable evidence.
 *
 * Known limits (availability only, fail closed):
 *   - a harness that is not a recognised Claude CLI shape and runs directly
 *     under init (a custom harness in a container whose PID 1 started it, or
 *     one reparented to PID 1) records an unverified hold: no pid, binding
 *     until it expires, not freed when it crashes.
 *   - with no session id, the hook's `ppid:<pid>` identity fallback uses
 *     this `pid`. When it is a pid that changes from call to call (the hook
 *     itself, when its parent IS PID 1, or a short-lived wrapper started for
 *     each call), each call gets a new identity, and its own earlier
 *     unverified hold refuses it until that hold expires. A wrapper that
 *     persists across calls keeps one identity. Claude Code always sends a
 *     session id.
 */
export function resolveHarnessHolder({
  parentPid = process.ppid,
  read = readAncestor,
  maxHops = 8,
  platform = process.platform,
  viewIsOwn = procfsViewIsOwn,
  isHarness = () => false,
} = {}) {
  const linux = platform === 'linux';
  // The view is authenticated BEFORE any ancestor is read through it.
  const own = !linux || viewIsOwn();
  // The boundary check reads the RAW bytes (never the lossy argv split).
  const identified = (cmdline) => {
    if (!ArrayBuffer.isView(cmdline)) return false;
    try { return isHarness(cmdline) === true; } catch { return false; }
  };
  // One walk, the same steps as resolveHarnessPid; only a stop at a readable,
  // persistent ancestor through our own view is evidence on Linux — and at
  // the init boundary only one whose raw cmdline matches a Claude CLI argv shape.
  const unidentified = (pid) => ({ pid, verified: !linux });
  if (!validPid(parentPid)) return unidentified(process.pid);
  let pid = parentPid;
  for (let hop = 0; hop < maxHops; hop++) {
    const ancestor = read(pid);
    if (!ancestor) return unidentified(pid);
    if (!isTransientAncestor(ancestor.argv)) {
      const atInit = !validPid(ancestor.ppid);
      return { pid, verified: own && (!linux || !atInit || identified(ancestor.cmdline)) };
    }
    if (!validPid(ancestor.ppid)) return unidentified(pid);
    pid = ancestor.ppid;
  }
  return unidentified(pid);
}
