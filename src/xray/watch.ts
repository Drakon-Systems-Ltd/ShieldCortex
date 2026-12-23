/**
 * X-Ray Watch Mode
 *
 * Watches a directory for file changes and incrementally re-scans
 * only the changed files, printing new findings as they appear.
 */

import fs from 'fs';
import os from 'os';
import path from 'path';
import crypto from 'crypto';

import type { XRayFinding } from './types.js';
import { CoverageRecorder } from './coverage.js';
import { scanFileWithStatus, skipReasonFor } from './file-scanner.js';
import { enclosingSkillRoot, isManifestFile, realpathOr, skillManifest } from './skill-root.js';
import { calculateTrustScore } from './trust-score.js';
import { ALLOW_HIDDEN_DIRS, scanDirectory } from './dir-scanner.js';
import {
  appendActivity,
  emitDetectionEvent,
  endWatchSession,
  heartbeatWatchSession,
  recordWatchSessionEvent,
  startWatchSession,
} from './activity.js';
import { addFindings, FindingsStoreWriteRefusedError } from './findings-store.js';
import { sanitiseDisplayField, stringifyJsonTerminalSafe } from '../cli/term-ui.js';

// ── Constants ───────────────────────────────────────────────

const DEBOUNCE_MS = 500;
/** An install changes thousands of files under the same few folders. */
const MANIFEST_CACHE_MS = 1000;

const IGNORE_DIRS = new Set([
  'node_modules', '.git', '.next', 'dist', 'build', '.cache', '.turbo', '__pycache__', '.venv',
  '.shieldcortex', 'Library', 'Caches', 'Cache_Data', 'GPUCache', 'Code Cache',
  'Application Support', 'Group Containers', 'Saved Application State',
  'Containers', '.Trash', '.npm', '.nvm', '.local',
]);

/** Paths that should never be watched — too broad or trigger OS permission dialogs */
const IGNORE_PATH_PATTERNS = [
  '/private/var/',
  '/var/db/',
  '/var/log/',
  '/var/folders/',
  '/System/',
  '/Applications/',
  '/usr/',
  '/Library/',          // system Library
  '/tmp/com.apple.',
];

// ── Helpers ─────────────────────────────────────────────────

let manifestCache = new Map<string, string | null>();
let manifestCacheUntil = 0;

function recentManifest(dir: string): string | null {
  if (Date.now() > manifestCacheUntil) {
    manifestCache = new Map();
    manifestCacheUntil = Date.now() + MANIFEST_CACHE_MS;
  }
  let manifest = manifestCache.get(dir);
  if (manifest === undefined) {
    manifest = skillManifest(dir);
    manifestCache.set(dir, manifest);
  }
  return manifest;
}

/** The skill or plugin folder a changed file belongs to, as a scan would see it. */
const skillOf = (filePath: string) => enclosingSkillRoot(filePath, recentManifest);

/**
 * Whether watch mode leaves a file out. Inside a skill or plugin folder nothing
 * is left out by folder name; only where the skill itself sits counts.
 */
export function shouldIgnore(filePath: string, skill = skillOf(filePath)): boolean {
  if (!ignoredInProject(filePath)) return false;
  if (!skill) return true;
  const location = `${realpathOr(skill.dir)}/`;
  return IGNORE_PATH_PATTERNS.some(p => location.includes(p));
}

function ignoredInProject(filePath: string): boolean {
  const parts = filePath.split(path.sep);
  if (parts.some(p => IGNORE_DIRS.has(p))) return true;

  // Security-relevant hidden dirs (.github/.claude/.cursor/.codex/.vscode/…)
  // are explicitly in scope for watch mode — they hold the agent-instruction /
  // CI surfaces X-Ray exists to protect. Shares ALLOW_HIDDEN_DIRS with the
  // directory scanner so a scan and a watch agree on what's watched. `.git`,
  // `node_modules`, `.venv` etc. are NOT in the allow-list and remain excluded
  // via the IGNORE_DIRS check above (which runs first).
  if (parts.some(p => ALLOW_HIDDEN_DIRS.has(p))) return false;

  // Resolve symlinks to check the real path
  let abs: string;
  try {
    abs = fs.realpathSync(path.resolve(filePath));
  } catch {
    abs = path.resolve(filePath);
  }

  if (IGNORE_PATH_PATTERNS.some(p => abs.includes(p))) return true;

  // Also check the real path's directory components (symlink may land in ignored dir)
  const realParts = abs.split(path.sep);
  if (realParts.some(p => IGNORE_DIRS.has(p))) return true;

  return false;
}

/** A folder itself, not a link to one. */
function isFolder(p: string): boolean {
  try {
    return fs.lstatSync(p).isDirectory();
  } catch {
    return false;
  }
}

function findingHash(f: XRayFinding): string {
  const key = `${f.file || ''}|${f.category}|${f.title}`;
  return crypto.createHash('sha256').update(key).digest('hex');
}

// ── ANSI colours ────────────────────────────────────────────

const c = {
  reset:     '\x1b[0m',
  bold:      '\x1b[1m',
  dim:       '\x1b[2m',
  red:       '\x1b[31m',
  green:     '\x1b[32m',
  yellow:    '\x1b[33m',
  cyan:      '\x1b[36m',
  brightRed: '\x1b[91m',
};

function severityColour(severity: string): string {
  switch (severity) {
    case 'critical': return c.red;
    case 'high': return c.brightRed;
    case 'medium': return c.yellow;
    case 'low': return c.cyan;
    default: return c.dim;
  }
}

// ── Public API ──────────────────────────────────────────────

/**
 * Watch a directory for changes and incrementally scan changed files.
 */
export async function watchDirectory(
  dirPath: string,
  deep: boolean,
  options?: { json?: boolean },
): Promise<void> {
  const resolved = path.resolve(dirPath);

  // Block overly broad paths that trigger macOS permission dialogs
  const homedir = os.homedir();
  const dangerousPaths = ['/', '/Users', '/tmp', '/private', '/var', '/System', '/Applications', homedir];
  if (dangerousPaths.includes(resolved)) {
    console.error(`${c.red}${c.bold}Error:${c.reset} Watching "${resolved}" is too broad — it would scan system files and trigger OS permission dialogs.`);
    console.error(`${c.dim}Watch a specific project directory instead, e.g.:${c.reset}`);
    console.error(`  shieldcortex xray ${homedir}/Development/my-project --watch`);
    process.exit(1);
  }

  const seenHashes = new Set<string>();
  const json = options?.json ?? false;
  const session = startWatchSession(resolved, deep);

  // Debounce map: filePath → timeout
  const pending = new Map<string, ReturnType<typeof setTimeout>>();
  /** Those of them that came or went, and did not just change. */
  const renamed = new Set<string>();
  const heartbeat = setInterval(() => {
    heartbeatWatchSession(session.id);
  }, 30_000);

  console.log(`${c.cyan}${c.bold}Watching ${resolved} for changes... (Ctrl+C to stop)${c.reset}`);

  /** A folder that appeared: one scan for all of it. What it left out is a finding of this folder. */
  async function scanNewFolder(filePath: string, abs: string): Promise<{ findings: XRayFinding[]; filesScanned: number }> {
    for (const other of pending.keys()) if (other.startsWith(filePath + path.sep)) renamed.delete(other);
    const { findings, filesScanned } = await scanDirectory(abs, deep);
    return { findings: findings.map((f) => (f.category === 'incomplete-scan' ? { ...f, file: abs } : f)), filesScanned };
  }

  async function handleChange(filePath: string, isRename: boolean): Promise<void> {
    const abs = path.resolve(resolved, filePath);
    const newFolder = isRename && isFolder(abs);
    // Both can change what the folders around them are.
    if (isManifestFile(abs)) manifestCache.clear();
    if (newFolder) for (const dir of [abs, path.dirname(abs)]) manifestCache.delete(dir);

    const skill = skillOf(newFolder ? path.join(abs, 'any') : abs);
    if (shouldIgnore(abs, skill)) return;

    if (newFolder) {
      if (skill) report(abs, 'dir', await scanNewFolder(filePath, abs));
      return;
    }

    try {
      if (!fs.statSync(abs).isFile()) return;
    } catch (err) {
      if (skipReasonFor(err) === 'absent') return;
    }

    const { findings, scanned, reason } = await scanFileWithStatus(abs, deep, { inSkill: !!skill });
    if (reason === 'absent') return;
    if (reason) {
      // A changed file of a skill that could not be scanned or judged is
      // reported; in an ordinary project it is not.
      if (!skill) return;
      const recorder = new CoverageRecorder(resolved);
      recorder.add(abs, reason, { manifest: skill.manifest });
      findings.push({ ...recorder.finding(0)!, file: abs, evidence: reason });
    }
    report(abs, 'file', { findings, filesScanned: scanned ? 1 : 0 });
  }

  function report(abs: string, targetType: 'file' | 'dir', { findings, filesScanned }: { findings: XRayFinding[]; filesScanned: number }): void {
    const newFindings: XRayFinding[] = [];

    for (const f of findings) {
      const h = findingHash(f);
      if (!seenHashes.has(h)) {
        seenHashes.add(h);
        newFindings.push(f);
      }
    }

    if (newFindings.length === 0) return;

    // What this change left out counts each time, also when it was reported before.
    const isNew = new Set(newFindings);
    const { score, riskLevel } = calculateTrustScore(findings.filter((f) => f.category === 'incomplete-scan' || isNew.has(f)));
    const scannedAt = new Date().toISOString();

    try {
      addFindings(session.id, 'watch', abs, newFindings);
    } catch (err) {
      // An unreadable findings file is refused, not replaced (#801). Report it
      // and keep watching; the findings are still reported below.
      if (!(err instanceof FindingsStoreWriteRefusedError)) throw err;
      console.error(`${c.yellow}${c.bold}Warning:${c.reset} ${err.message}`);
    }

    appendActivity({
      kind: 'watch',
      status: 'detected',
      target: abs,
      targetType,
      deepScan: deep,
      trustScore: score,
      riskLevel,
      filesScanned,
      findingCount: newFindings.length,
      scannedAt,
      summary: `${newFindings.length} new findings detected in watch mode`,
    });
    recordWatchSessionEvent(session.id, {
      findingsDetected: newFindings.length,
      riskLevel,
      summary: `${path.basename(abs)} triggered ${newFindings.length} new findings`,
      scannedAt,
    });
    emitDetectionEvent({
      target: abs,
      findingCount: newFindings.length,
      riskLevel,
      severity: newFindings[0]?.severity ?? 'info',
      summary: `${newFindings.length} new finding${newFindings.length === 1 ? '' : 's'} in ${path.basename(abs)}`,
    });

    if (json) {
      console.log(stringifyJsonTerminalSafe({
        file: abs,
        trustScore: score,
        riskLevel,
        findings: newFindings,
        detectedAt: scannedAt,
      }));
    } else {
      console.log('');
      console.log(`${c.bold}[${new Date().toLocaleTimeString()}]${c.reset} ${c.cyan}${sanitiseDisplayField(abs)}${c.reset}  (score: ${score}, risk: ${riskLevel})`);
      for (const f of newFindings) {
        const sc = severityColour(f.severity);
        console.log(`  ${sc}[${f.severity.toUpperCase()}]${c.reset} [${f.category}] ${f.title}`);
        if (f.evidence) {
          console.log(`    ${c.dim}${sanitiseDisplayField(f.evidence)}${c.reset}`);
        }
      }
    }
  }

  const watcher = fs.watch(resolved, { recursive: true }, (event, filename) => {
    if (!filename) return;
    const filePath = filename.toString();

    if (event === 'rename') renamed.add(filePath);

    // Debounce
    const existing = pending.get(filePath);
    if (existing) clearTimeout(existing);

    pending.set(filePath, setTimeout(() => {
      pending.delete(filePath);
      handleChange(filePath, renamed.delete(filePath)).catch((err: Error) => {
        console.error(`${c.yellow}${c.bold}Warning:${c.reset} ${sanitiseDisplayField(filePath)} could not be checked: ${sanitiseDisplayField(err.message)}`);
      });
    }, DEBOUNCE_MS));
  });

  // Keep the process alive until Ctrl+C
  return new Promise<void>((resolve) => {
    process.on('SIGINT', () => {
      clearInterval(heartbeat);
      watcher.close();
      endWatchSession(session.id);
      console.log(`\n${c.dim}Watch stopped.${c.reset}`);
      resolve();
    });
  });
}
