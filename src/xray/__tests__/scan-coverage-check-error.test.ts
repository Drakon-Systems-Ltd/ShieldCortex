import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import fs from 'fs';

import { PLAIN, put, SKILL_MD, tmp } from './scan-coverage-fixtures.js';

/** A content check that fails says nothing about the file, so it is not a clean result. */

let root: string;
let scanFileWithStatus: typeof import('../file-scanner.js').scanFileWithStatus;
let scanFile: typeof import('../file-scanner.js').scanFile;
let scanDirectory: typeof import('../dir-scanner.js').scanDirectory;

beforeAll(async () => {
  root = tmp('check-error');
  jest.unstable_mockModule('../patterns.js', () => ({
    detectFilenameDirectives: () => [],
    detectPatterns: () => { throw new Error('check failed'); },
  }));
  ({ scanFileWithStatus, scanFile } = await import('../file-scanner.js'));
  ({ scanDirectory } = await import('../dir-scanner.js'));
});
afterAll(() => {
  jest.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

describe('a file whose content check fails', () => {
  it.each([['index.js', PLAIN], ['notes.txt', 'plain text\n'], ['SKILL.md', SKILL_MD]])(
    'is not counted as scanned: %s', async (name, body) => {
      const file = put(root, name, body);
      const status = await scanFileWithStatus(file, false).catch((e: Error) => ({ threw: e.message }));
      expect(status).toMatchObject({ scanned: false, reason: 'unreadable' });
      await expect(scanFile(file, false)).rejects.toThrow('check failed');
    });

  it('is counted for --ci when it is a code, JSON or image file', async () => {
    const dir = tmp('check-count');
    put(dir, 'index.js', PLAIN);
    put(dir, 'notes.txt', 'plain text\n');
    const { coverage } = await scanDirectory(dir, false);
    fs.rmSync(dir, { recursive: true, force: true });
    expect(coverage).toMatchObject({ skippedCount: 2, readErrors: { 'check-failed': 1 } });
  });
});
