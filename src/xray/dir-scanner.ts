/**
 * X-Ray Directory Scanner
 *
 * Walks a directory tree, scans each file, checks package.json if present,
 * and aggregates findings into a single XRayResult.
 */

import path from 'path';

import type { XRayFinding, XRayResult } from './types.js';
import { buildScanResult, CoverageRecorder } from './coverage.js';
import { isSourceFile, scanFileWithStatus } from './file-scanner.js';
import { planWalk } from './scan-walk.js';
import { enclosingSkillRoot, isManifestFile } from './skill-root.js';

// ── Constants ───────────────────────────────────────────────

/** Directories to skip when walking. Never applied inside a skill or plugin (see scan-walk.ts). */
const SKIP_DIRS = new Set([
  'node_modules', '.git', '.svn', '.hg', 'dist', 'build', '.next',
  '__pycache__', '.tox', '.venv', 'venv', '.cache', 'coverage',
  'Caches', 'CacheStorage', 'IndexedDB', 'GPUCache',
]);

/**
 * Hidden directories that are scanned in an ordinary project. They hold agent
 * instructions, settings and CI files (skills, slash commands, settings hooks,
 * workflow YAML, editor tasks). Every other hidden directory is skipped there,
 * and so is each name in `SKIP_DIRS`. In a skill or plugin folder no directory
 * is skipped by name.
 *
 * Shared with watch mode (`watch.ts` imports this) so a scan and a watch agree
 * on exactly which hidden dirs are in scope — one source of truth.
 */
export const ALLOW_HIDDEN_DIRS = new Set([
  '.github', '.claude', '.cursor', '.codex', '.vscode', '.agents', '.openclaw',
]);

/**
 * Whether to descend into a directory while walking. Recurse when it's not in
 * the skip-list AND it's either not hidden or explicitly allow-listed. Exported
 * so watch mode mirrors the identical rule.
 */
export function shouldWalkDir(name: string): boolean {
  return !SKIP_DIRS.has(name) && (!name.startsWith('.') || ALLOW_HIDDEN_DIRS.has(name));
}

/** Absolute path prefixes to never scan — system/OS files that always produce false positives. */
const SKIP_PATH_PREFIXES = [
  '/System/',
  '/Library/',
  '/usr/',
  '/bin/',
  '/sbin/',
  '/private/var/',
  '/System/Volumes/Preboot/',
  '/System/Volumes/Data/private/',
];

/** Path segments that indicate non-code data we should skip. */
const SKIP_PATH_SEGMENTS = [
  '/Library/Caches/',
  '/Library/Application Support/Google/Chrome/',
  '/Library/Application Support/Firefox/',
  '/Library/Application Support/Arc/',
  '/Library/Containers/',
  '/Library/News/',
  '/Library/Mail/',
  '/Library/Messages/',
  '/Library/Safari/',
  '/Library/Cookies/',
  '/Library/Saved Application State/',
  '/Library/WebKit/',
  '/.Trash/',
];

/** Check if a full file path should be excluded from scanning. */
function isExcludedPath(filePath: string): boolean {
  for (const prefix of SKIP_PATH_PREFIXES) {
    if (filePath.startsWith(prefix)) return true;
  }
  for (const segment of SKIP_PATH_SEGMENTS) {
    if (filePath.includes(segment)) return true;
  }
  return false;
}

// ── Public API ──────────────────────────────────────────────

/**
 * Scan an entire directory for X-Ray findings.
 *
 * Inside a skill or plugin folder nothing is skipped by name, and anything
 * that could not be scanned, or judged by its text, makes the result
 * incomplete, never SAFE. An ordinary project keeps its skip-list; what it left
 * out is in `coverage`.
 *
 * @param dirPath - Path to the directory to scan
 * @param deep - If true, performs deeper analysis (Pro feature)
 */
export async function scanDirectory(dirPath: string, deep: boolean): Promise<XRayResult> {
  const findings: XRayFinding[] = [];
  const recorder = new CoverageRecorder(dirPath);
  const files = planWalk(
    dirPath,
    { skipFolder: (name) => !shouldWalkDir(name), excluded: isExcludedPath },
    recorder,
  );

  let filesScanned = 0;
  for (const { file, manifest } of files) {
    const { findings: found, scanned, reason, error } = await scanFileWithStatus(file, deep, { inSkill: !!manifest });
    findings.push(...found);
    if (error && isSourceFile(file)) recorder.addError(error);
    if (scanned) filesScanned++;
    // A file that is gone again was not read. Only in a skill does that leave something out.
    const left = reason === 'absent' ? manifest && 'unreadable' : reason;
    if (left) recorder.add(file, left, { manifest });
  }

  return buildScanResult({ target: dirPath, deep, findings, filesScanned, recorder });
}

/**
 * Scan one file as the whole target. A file that cannot be scanned is not a
 * clean result. A manifest is a file of a skill wherever it is, also in the
 * home folder, where it says nothing about the folders beside it.
 */
export async function scanSingleFile(filePath: string, deep: boolean): Promise<XRayResult> {
  const recorder = new CoverageRecorder(path.dirname(filePath));
  const full = path.resolve(filePath);
  const manifest = enclosingSkillRoot(full)?.manifest ?? (isManifestFile(full) ? full : null);
  const { findings, scanned, reason, error } = await scanFileWithStatus(filePath, deep, { inSkill: !!manifest });
  if (error && isSourceFile(filePath)) recorder.addError(error);
  if (reason) recorder.add(filePath, reason === 'absent' ? 'unreadable' : reason, { manifest });
  return buildScanResult({ target: filePath, deep, findings, filesScanned: scanned ? 1 : 0, recorder });
}
