/**
 * PR A r29 (Sol r27 B1): the managed-pin path's one rule for "not there".
 * Only the managed-pin row and step use it; main's shared readers keep their
 * own rules.
 */
import fs from 'fs';
import path from 'path';

/**
 * PR A r29 (Sol r27 B1): the managed path's ONE rule for "not there". `p` is
 * `absent` only when `lstat` reports ENOENT for it and for every component
 * up to the first entry that exists, and that entry is a directory — below
 * `~/.openclaw` a real one (not a link, dangling or not); `~/.openclaw`
 * itself, its ancestors and anything outside it may be a link that resolves
 * to a directory (the supported symlinked-HOME rule, as before). An entry
 * that exists at `p` is `present` (the caller judges it); any other `lstat`
 * error, a dangling link, or a non-directory on the way is `unknown` —
 * never absence. A `stat`/`realpath`/`readdir` ENOENT is not absence by
 * itself (it also covers an existing link whose target is gone).
 */
export type ObservedAbsence = 'absent' | 'present' | 'unknown';
export function observedAbsence(home: string, p: string): ObservedAbsence {
  const oc = path.join(home, '.openclaw');
  const belowOc = (q: string): boolean => {
    const rel = path.relative(oc, q);
    return !!rel && rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel);
  };
  let cur = path.resolve(p);
  let first = true;
  for (;;) {
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cur);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ENOENT') return 'unknown';
      const parent = path.dirname(cur);
      if (parent === cur) return 'unknown';
      cur = parent;
      first = false;
      continue;
    }
    if (first) return 'present';
    if (st.isDirectory()) return 'absent';
    if (st.isSymbolicLink() && !belowOc(cur)) {
      try {
        return fs.statSync(cur).isDirectory() ? 'absent' : 'unknown';
      } catch {
        return 'unknown';
      }
    }
    return 'unknown';
  }
}
