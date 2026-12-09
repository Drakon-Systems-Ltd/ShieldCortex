/**
 * probePath: tell "absent" apart from "denied" and "broken". Shared by doctor
 * and the OpenClaw workspace resolver (src/setup/openclaw-workspaces.ts).
 * Moved verbatim from src/cli/doctor.ts, which re-exports it.
 */
import fs from 'fs';

/**
 * How a path actually failed to be readable.
 *
 * `fs.existsSync()` collapses three very different states into one `false`:
 * "not created yet", "there but I'm not allowed to look at it", and "the
 * filesystem returned something else entirely". #131 made doctor treat that
 * `false` as the friendly fresh-install state, so a root-owned
 * `~/.shieldcortex` — the classic artefact of a single `sudo shieldcortex …`
 * run — reported a clean bill of health on a genuinely broken install. A
 * diagnostic going green on the box it exists to diagnose is its worst
 * possible failure mode (#132).
 *
 * probePath() keeps the cases apart. `statSync` is injectable so tests can
 * drive every branch deterministically, including on hosts where the test
 * runner is root and chmod cannot deny it anything.
 */
export type PathProbe =
  | { kind: 'present'; stat: fs.Stats }
  | { kind: 'absent' }
  | { kind: 'denied'; code: string; message: string }
  | { kind: 'error'; code: string; message: string };

export function probePath(
  target: string,
  statSync: (p: string) => fs.Stats = fs.statSync,
): PathProbe {
  try {
    return { kind: 'present', stat: statSync(target) };
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException)?.code ?? 'UNKNOWN';
    const message = err instanceof Error ? err.message : String(err);
    // ENOENT is the only code that means "genuinely not there yet".
    if (code === 'ENOENT') return { kind: 'absent' };
    if (code === 'EACCES' || code === 'EPERM') return { kind: 'denied', code, message };
    return { kind: 'error', code, message };
  }
}
