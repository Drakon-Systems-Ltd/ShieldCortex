/**
 * read-secret-file, PR #1237 fix round 1 (review findings).
 *
 *  - file: URIs drop ?query / #fragment before the basename is read, and keep
 *    an encoded %3F / %23 as part of the filename.
 *  - Drive-relative (`C:name`) and drive-qualified file URLs get the Win32
 *    trailing dot / blank trim; a POSIX trailing dot stays distinct.
 *  - The `\\.\` device form, and the forward-slash `//./` and `//?/` forms when
 *    a drive follows, are normalised like a drive path; only an exact `\\?\` is
 *    verbatim.
 *  - known_hosts / authorized_keys name prefixes never veto a strong store
 *    (a kdbx / ppk format) inside `.ssh`.
 */
import { describe, it, expect } from '@jest/globals';
import { evaluateToolCall } from '../tool-action-guard.js';
import { classifyReadPath, normaliseReadPath } from '../read-secret-path.js';

const MCP = 'mcp__filesystem__read_text_file';
const verdict = (tool: string, args: Record<string, unknown>) => {
  const v = evaluateToolCall(tool, args);
  return { decision: v.decision, severity: v.severity, signals: v.signals };
};
const CARD = { decision: 'require_approval', severity: 'dangerous', signals: ['touch-sensitive-path'] };

describe('R1237-F1: file: URI query and fragment', () => {
  it.each([
    'file:///home/u/.aws/credentials?x=1',
    'file:///home/u/.aws/credentials#frag',
    'file:///home/u/.aws/credentials?a=1#frag',
    'file://localhost/home/u/.aws/credentials?x=1',
  ])('%s is the credentials store', uri => {
    expect(normaliseReadPath(uri)).toBe('~/.aws/credentials');
    expect(classifyReadPath(uri)).toEqual({ kind: 'store', store: expect.any(String) });
    expect(verdict('Read', { file_path: uri })).toEqual(CARD);
    expect(verdict(MCP, { path: uri })).toEqual(CARD);
  });

  it('an encoded ? or # is part of the file name, not a delimiter (control)', () => {
    expect(normaliseReadPath('file:///home/u/x%3Fy/notes.md')).toBe('~/x?y/notes.md');
    expect(normaliseReadPath('file:///home/u/a%23b/.netrc')).toBe('~/a#b/.netrc');
    expect(classifyReadPath('file:///home/u/x%3Fy/.netrc')).toEqual({ kind: 'store', store: 'named-store' });
  });
});

describe('R1237-F2: Windows drive-relative paths and drive-qualified file URLs', () => {
  it.each([
    ['C:.netrc.', '.netrc'],
    ['C:.netrc', '.netrc'],
    ['c:proj\\.env.', 'proj/.env'],
    ['file:///D:/proj/.netrc.', '/proj/.netrc'],
    ['file:///C:/srv/app/.env. ', '/srv/app/.env'],
  ])('%s normalises to %s and is classified as a store', (raw, norm) => {
    expect(normaliseReadPath(raw)).toBe(norm);
    expect(classifyReadPath(raw).kind).toBe('store');
    expect(verdict('Read', { file_path: raw })).toEqual(CARD);
  });

  it('POSIX trailing-dot control: a bare absolute path keeps its dot (and is not class 7)', () => {
    expect(normaliseReadPath('/srv/app/notes.md.')).toBe('/srv/app/notes.md.');
    expect(classifyReadPath('/srv/app/notes.md.')).toEqual({ kind: 'none' });
  });
});

describe('R1237-O1: device prefixes (forward-slash ones only with a drive) are normalised, only exact \\\\?\\ is verbatim', () => {
  it.each([
    '\\\\.\\C:\\Users\\bob\\.netrc.',
    '//./C:/Users/bob/.netrc.',
    '//?/C:/Users/bob/.netrc.',
    '\\\\.\\C:\\Users\\bob\\.docker\\config.json.',
    '\\\\.\\C:\\Users\\bob\\.git-credentials. ',
  ])('%s cards', raw => {
    expect(classifyReadPath(raw).kind).toBe('store');
    expect(verdict('Read', { file_path: raw })).toEqual(CARD);
  });

  it('exact \\\\?\\ stays verbatim; the forward-slash //?/ spelling is trimmed', () => {
    expect(normaliseReadPath('\\\\?\\C:\\Users\\bob\\notes.md.')).toBe('~/notes.md.');
    expect(normaliseReadPath('//?/C:/Users/bob/notes.md.')).toBe('~/notes.md');
    expect(normaliseReadPath('\\\\.\\C:\\Users\\bob\\notes.md.')).toBe('~/notes.md');
  });
});

describe('R1237-F3: an SSH public-list name prefix never vetoes a strong store', () => {
  it.each([
    ['/home/u/.ssh/known_hosts.kdbx', 'password-store'],
    ['/home/u/.ssh/authorized_keys.kdbx', 'password-store'],
    ['/home/u/.ssh/known_hosts.ppk', 'ssh-key'],
    ['/home/u/.ssh/authorized_keys_backup.ppk', 'ssh-key'],
  ])('%s is a store', (p, store) => {
    expect(classifyReadPath(p)).toEqual({ kind: 'store', store });
    expect(verdict(MCP, { path: p })).toEqual(CARD);
  });

  it.each([
    '/home/u/.ssh/known_hosts', '/home/u/.ssh/known_hosts.old', '/home/u/.ssh/authorized_keys',
    '/home/u/.ssh/authorized_keys2',
  ])('control: %s stays excluded', p => {
    expect(classifyReadPath(p)).toEqual({ kind: 'excluded', reason: 'ssh-public-list' });
  });
});
