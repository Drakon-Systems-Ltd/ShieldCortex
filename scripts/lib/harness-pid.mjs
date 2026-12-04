import { readFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { basename } from 'node:path';

const validPid = (pid) => Number.isInteger(pid) && pid > 1;

/** Read only process-table ancestry, never an inherited environment hint. */
export function readAncestor(pid) {
  try {
    if (process.platform === 'linux') {
      const stat = readFileSync(`/proc/${pid}/stat`, 'utf8');
      const end = stat.lastIndexOf(')');
      if (end < 0) return null;
      const ppid = Number(stat.slice(end + 2).split(/\s+/)[1]);
      const argv = readFileSync(`/proc/${pid}/cmdline`).toString('utf8').split('\0').filter(Boolean);
      return validPid(ppid) && argv.length ? { ppid, argv } : null;
    }
    const line = execFileSync('ps', ['-o', 'ppid=,args=', '-p', String(pid)], { encoding: 'utf8' }).trim();
    const match = line.match(/^(\d+)\s+(.+)$/);
    return match && validPid(Number(match[1])) ? { ppid: Number(match[1]), argv: match[2].split(/\s+/) } : null;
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
 *     (non-transient) ancestor. A view of another namespace's numbering, an
 *     ancestor that cannot be read, a transient one with no valid parent, or
 *     a walk that ran out of hops: the harness cannot be identified — false,
 *     and the caller must not record the pid as reapable evidence.
 */
export function resolveHarnessHolder({
  parentPid = process.ppid,
  read = readAncestor,
  maxHops = 8,
  platform = process.platform,
  viewIsOwn = procfsViewIsOwn,
} = {}) {
  const linux = platform === 'linux';
  // The view is authenticated BEFORE any ancestor is read through it.
  const own = !linux || viewIsOwn();
  // One walk, the same steps as resolveHarnessPid; only a stop at a readable,
  // persistent ancestor through our own view is evidence on Linux.
  const unidentified = (pid) => ({ pid, verified: !linux });
  if (!validPid(parentPid)) return unidentified(process.pid);
  let pid = parentPid;
  for (let hop = 0; hop < maxHops; hop++) {
    const ancestor = read(pid);
    if (!ancestor) return unidentified(pid);
    if (!isTransientAncestor(ancestor.argv)) return { pid, verified: own };
    if (!validPid(ancestor.ppid)) return unidentified(pid);
    pid = ancestor.ppid;
  }
  return unidentified(pid);
}
