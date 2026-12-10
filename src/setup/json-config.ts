/**
 * Shared, dependency-free helpers for reading and writing user-owned JSON
 * config files during install.
 *
 * The whole point: an installer must NEVER replace a user's config because a
 * file was momentarily unparseable (trailing comma, JSONC `// comments` — VS
 * Code / Cursor config files are JSONC — or a partial concurrent write by
 * Claude Code itself). The historical bug: read with `catch { return {} }`,
 * then unconditionally write the mutated object back, wiping everything the
 * file held.
 *
 * This mirrors the discipline the uninstall path already follows
 * (uninstall.ts: "aborting to avoid corruption"): if a file EXISTS but won't
 * parse, abort — don't pretend it was empty.
 */

import fs from 'fs';
import path from 'path';
import { randomBytes } from 'crypto';
import { execSync } from 'child_process';
import { withOwnConfigWrite } from '../audit/agent-config-watch-own-write.js';

/** Suffix for the safety copy written before any mutating write. */
export const BACKUP_SUFFIX = '.bak-shieldcortex';

/**
 * Read a JSON config file.
 *
 * - Missing file → `{}` (a fresh install legitimately starts from nothing).
 * - Exists and parses → the parsed object.
 * - Exists but does NOT parse → THROW (never silently return `{}`, which would
 *   let the caller overwrite the file with only its own entries).
 *
 * VS Code / Cursor `mcp.json` files are JSONC and may contain `//` comments;
 * `JSON.parse` rejects those. That rejection is the CORRECT safe outcome here
 * (better to abort than wipe), so the thrown message says so explicitly rather
 * than silently stripping comments and rewriting (which would still lose the
 * user's formatting and comments).
 */
export function readJsonConfigOrAbort(filePath: string): Record<string, any> {
  if (!fs.existsSync(filePath)) {
    return {};
  }

  const raw = fs.readFileSync(filePath, 'utf-8');
  // An existing but empty/whitespace file is treated as empty config — there
  // is no content to lose, so this is not the corruption case.
  if (raw.trim() === '') {
    return {};
  }

  try {
    return JSON.parse(raw);
  } catch (err: any) {
    throw new Error(
      `ShieldCortex: refusing to overwrite ${filePath} — it exists but is not valid JSON ` +
        `(${err.message}). Aborting to avoid corruption. ` +
        `Note: JSON-with-comments (JSONC, // comments) and trailing commas are not supported here. ` +
        `Fix or remove the file, then re-run the installer.`,
    );
  }
}

/**
 * Write a JSON config file atomically, backing up any existing file first.
 *
 * The torn-write hazard this guards against: an in-place `fs.writeFileSync`
 * can leave a TRUNCATED file if the process dies mid-write — and the targets
 * here include `~/.claude.json`, Claude Code's primary state file. So instead
 * the new content is written to a sibling temp file and then `renameSync`d
 * into place (atomic on the same filesystem); a reader never sees a partial
 * file, and a crash between temp-write and rename leaves the ORIGINAL intact.
 *
 * Sequence:
 *  1. Ensure the parent directory exists.
 *  2. If the target already exists, copy it to `<path>${BACKUP_SUFFIX}` first.
 *  3. Write the new JSON (2-space indent + trailing newline) to a temp file.
 *  4. `renameSync` the temp file over the target.
 *
 * The original file is never deleted or overwritten before step 4 succeeds, so
 * a failure during the temp-write leaves the live config untouched; the temp
 * file is cleaned up on failure. Mirrors the tmp+rename precedent in
 * `openclaw.ts`.
 *
 * Note: the backup is SINGLE-GENERATION — it captures the pre-write state and
 * is overwritten on every run, so it only ever reflects the file as it was
 * immediately before the most recent write.
 */
export function writeJsonConfigWithBackup(filePath: string, data: unknown): void {
  // #916: ShieldCortex's own write of a watched agent config records its own baseline.
  withOwnConfigWrite(filePath, () => writeJsonConfigWithBackupRaw(filePath, data));
}

function writeJsonConfigWithBackupRaw(filePath: string, data: unknown): string {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (fs.existsSync(filePath)) {
    fs.copyFileSync(filePath, `${filePath}${BACKUP_SUFFIX}`);
  }
  const tmp = `${filePath}.tmp-shieldcortex`;
  try {
    const out = JSON.stringify(data, null, 2) + '\n';
    fs.writeFileSync(tmp, out, 'utf-8');
    fs.renameSync(tmp, filePath);
    return out;
  } catch (err) {
    // Leave the original file untouched; just clean up the temp file.
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      /* best-effort cleanup */
    }
    throw err;
  }
}

/** Where a contained JSON write lands; see writeJsonFileContained. */
export interface ContainedJsonWrite {
  /** The file to replace: a regular file or an absent name, never a link. */
  readonly file: string;
  /** The single-generation backup name, in a directory the caller has validated. */
  readonly backup: string;
  /**
   * Test seam only: the staging name to create. Production leaves it unset and
   * gets a random name; either way it is created exclusively.
   */
  readonly stagingName?: string;
}

/**
 * Write JSON over `spec.file` without opening any pre-existing path for
 * writing.
 *
 * - The new content goes to a staging file created exclusively (O_CREAT |
 *   O_EXCL, so an existing name, link or not, is refused, never followed) with
 *   a random name in the directory of `spec.file`, and is renamed over it.
 * - The backup is written the same way, to its own exclusive staging file, and
 *   renamed over `spec.backup`. A rename replaces whatever directory entry was
 *   at the backup name (a link included) and never writes through it.
 * - The caller resolves and validates the directories first; this function
 *   does not follow `spec.file` if it is a link (it refuses).
 *
 * Returns the exact text written. Not atomic against a same-user process that
 * swaps a directory between the caller's check and the rename: Node has no
 * directory-handle-relative calls to rule that out.
 */
export function writeJsonFileContained(spec: ContainedJsonWrite, data: unknown): string {
  refuseUnsafeBackupName(spec);
  let existing: Buffer | null = null;
  let mode = 0o666;
  try {
    const st = fs.lstatSync(spec.file);
    if (!st.isFile()) {
      throw new Error(`ShieldCortex: refusing to write ${spec.file} — it is not a regular file`);
    }
    existing = fs.readFileSync(spec.file);
    mode = st.mode & 0o777;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err;
  }
  if (existing !== null) {
    renameFromExclusiveStaging(spec.backup, existing, mode, undefined);
  }
  const out = JSON.stringify(data, null, 2) + '\n';
  renameFromExclusiveStaging(spec.file, out, mode, spec.stagingName);
  return out;
}

/**
 * Checked before either file is touched. The backup must be a different
 * destination from the file (same path, or the same directory entry on a
 * case-insensitive filesystem or through a hard link): otherwise the final
 * rename would replace the backup just made and leave no pre-write copy. A
 * directory at the backup name is refused with a plain message rather than a
 * raw rename error. Both apply only when a backup will be written, that is
 * when the file exists; a fresh install writes no backup and is not refused.
 */
function refuseUnsafeBackupName(spec: ContainedJsonWrite): void {
  if (path.resolve(spec.file) === path.resolve(spec.backup)) {
    throw new Error(`ShieldCortex: refusing to write ${spec.file} — its backup name ${spec.backup} is the same file, so no backup could be kept; nothing was written`);
  }
  let file: fs.Stats;
  try {
    file = fs.lstatSync(spec.file);
  } catch {
    return; // no file yet, so no backup is written
  }
  let backup: fs.Stats;
  try {
    backup = fs.lstatSync(spec.backup);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return;
    throw err;
  }
  if (backup.isDirectory()) {
    throw new Error(`ShieldCortex: refusing to write ${spec.file} — ${spec.backup} is a directory, so no backup can be kept there; move it aside and run this again. Nothing was written`);
  }
  if (file.dev === backup.dev && file.ino === backup.ino) {
    throw new Error(`ShieldCortex: refusing to write ${spec.file} — its backup name ${spec.backup} is the same file, so no backup could be kept; nothing was written`);
  }
}

function renameFromExclusiveStaging(dest: string, content: string | Buffer, mode: number, name: string | undefined): void {
  const staging = path.join(
    path.dirname(dest),
    name ?? `.${path.basename(dest)}.${randomBytes(12).toString('hex')}.shieldcortex-staging`,
  );
  // 'wx' = O_CREAT | O_EXCL: fails on any existing name, and does not follow a link there.
  const fd = fs.openSync(staging, 'wx', mode);
  let created = true;
  try {
    try {
      fs.writeFileSync(fd, content); // with an fd: writes it all, at the start of our new file
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(staging, dest);
    created = false;
  } finally {
    if (created) {
      try { fs.unlinkSync(staging); } catch { /* best-effort cleanup of our own staging file */ }
    }
  }
}

/**
 * Ownership check: an `mcpServers` entry "looks like ShieldCortex" if its
 * command path or any args string contains a `shieldcortex` / `shield-cortex`
 * token.
 *
 * `mcpServers.memory` is a generic key — the official upstream
 * `@modelcontextprotocol/server-memory` registers under the same name — so
 * BOTH the install path (before overwriting an entry) and the uninstall path
 * (before deleting one) MUST verify ownership or risk clobbering an unrelated
 * MCP server the user installed. This is the single canonical definition;
 * `claude-md.ts` and `uninstall.ts` import it rather than each holding a copy.
 */
export function looksLikeShieldcortex(entry: unknown): boolean {
  if (!entry || typeof entry !== 'object') return false;
  const e = entry as { command?: unknown; args?: unknown };
  const tokens: string[] = [];
  if (typeof e.command === 'string') tokens.push(e.command);
  if (Array.isArray(e.args)) for (const a of e.args) if (typeof a === 'string') tokens.push(a);
  return tokens.some((t) => /shield[-]?cortex/i.test(t));
}

/** A resolved MCP stdio command: an executable plus its argv. */
export interface McpServerCommand {
  command: string;
  args: string[];
}

/**
 * Resolve the ABSOLUTE `dist/index.js` the MCP server should run. Prefers the
 * globally-installed package's entry (so an editor points at the user's real
 * install, not a transient npx/local checkout), falling back to the caller's
 * bundled entry.
 *
 * The global `shieldcortex` bin IS `dist/index.js` (package.json `bin` maps it
 * directly), so `realpath`-ing the resolved bin yields that install's absolute
 * entry file — no layout guessing.
 *
 * @param distEntry Absolute path to this package's `dist/index.js` (the caller
 *   resolves it from its own `__dirname`), used when no global install resolves.
 */
export function resolveMcpEntryPath(distEntry: string): string {
  try {
    const whichCmd = process.platform === 'win32' ? 'where' : 'which';
    const resolved = execSync(`${whichCmd} shieldcortex`, {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'ignore'],
    })
      .trim()
      .split('\n')[0]
      .trim();
    if (resolved && fs.existsSync(resolved)) {
      // The bin is a symlink/wrapper to the install's dist/index.js — follow it
      // to the real absolute entry file.
      const real = fs.realpathSync(resolved);
      if (real && path.basename(real) === 'index.js' && fs.existsSync(real)) {
        return real;
      }
    }
  } catch {
    // No global install on PATH — fall through to the bundled entry.
  }
  return distEntry;
}

/**
 * Resolve the stdio command an editor (Codex / VS Code Copilot / Cursor) should
 * launch to start the ShieldCortex MCP server.
 *
 * PATH-IMMUNE by construction (issue #76): emits the ABSOLUTE node binary
 * (`process.execPath`) plus the ABSOLUTE `dist/index.js`. It never emits the
 * `shieldcortex` shebang bin as the command — that relies on `#!/usr/bin/env
 * node` finding `node` on PATH, and GUI/launchd spawn environments (VS Code,
 * Claude Code's own launcher) frequently lack the node prefix, so the process
 * dies before the MCP handshake and the operator sees only a bare JSON-RPC
 * `-32000` with no explanation. An absolute-node + absolute-script argv has no
 * PATH dependency at all.
 *
 * Also never `npx -y shieldcortex`: `npx` re-resolves dynamically on every
 * spawn, so a cache shift (version drift / fresh publish / cache miss) silently
 * changes the effective command. Editors hash their MCP config; a changed
 * command changes the hash and resets the active session, wiping context (the
 * 2026-04-22 fleet "fresh session" bug). Two absolute paths never drift.
 *
 * @param distEntry Absolute path to this package's `dist/index.js` (the caller
 *   resolves it from its own `__dirname` so we don't guess the layout).
 */
export function resolveMcpServerCommand(distEntry: string): McpServerCommand {
  return { command: process.execPath, args: [resolveMcpEntryPath(distEntry)] };
}
