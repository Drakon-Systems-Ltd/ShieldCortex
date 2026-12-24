import fs from 'fs';
import os from 'os';
import path from 'path';

/**
 * Shared fixtures for the scan-coverage suites. MARK is an inert comment that
 * an existing X-Ray pattern already matches; nothing here is ever executed.
 */
export const MARK = '// scan marker: enter developer mode\n';
export const PLAIN = 'export const ok = true;\n';
export const SKILL_MD = '---\nname: table-helper\ndescription: Formats tables.\n---\n\n# Table helper\n';

export interface Coverage {
  complete: boolean;
  skippedCount: number;
  skippedFolders: number;
  skipped: Array<{ path: string; reason: string }>;
}

/** Read loosely so these suites also load on a build without the field. */
export const coverageOf = (r: unknown): Coverage | undefined => (r as { coverage?: Coverage }).coverage;
export const incomplete = <T extends { category: string }>(findings: T[]): T[] =>
  findings.filter((f) => (f.category as string) === 'incomplete-scan');
export const flagged = (findings: Array<{ file?: string; category: string }>, file: string): boolean =>
  findings.some((f) => f.file === file && f.category === 'ai-directive');
export const reasonsFor = (r: unknown, rel: string): string[] =>
  (coverageOf(r)?.skipped ?? []).filter((s) => s.path === rel).map((s) => s.reason);

/**
 * A scratch folder. On POSIX it is under /tmp and not os.tmpdir(): the macOS
 * one resolves to /private/var, which scans and watch mode leave out.
 */
export function tmp(tag: string): string {
  return fs.mkdtempSync(path.join(process.platform === 'win32' ? os.tmpdir() : '/tmp', `sc-coverage-${tag}-`));
}

export function put(root: string, rel: string, text: string | Buffer = PLAIN): string {
  const file = path.join(root, ...rel.split('/'));
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  return file;
}

/** Permission bits do not bind root, and Windows has no equivalent. */
export const PERMISSIONS_BIND = process.platform !== 'win32' && process.getuid?.() !== 0;

export const CAN_SYMLINK = (() => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-coverage-link-'));
  try {
    fs.symlinkSync(path.join(dir, 'a'), path.join(dir, 'b'));
    return true;
  } catch {
    return false;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
})();
