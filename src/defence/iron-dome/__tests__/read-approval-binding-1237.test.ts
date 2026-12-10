/**
 * read-secret-file, Option B (PR #1237 r2 P2-a, r3 R3-3): a one-shot
 * approval of a read-origin card is filed and spent under `readApprovalHash`,
 * which binds the exact call digest (no whitespace collapse) and the session
 * cwd unless every path is proven absolute. A bag that needs a cwd it was not
 * given has no hash at all, and an explicit malformed hash is refused rather
 * than read as a request for the tolerant hash. The tolerant `hashToolCall`
 * is unchanged for every other caller. Every path is fabricated.
 */
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  approveRequest, consumeApproval, exactCallDigest, hashToolCall, listApprovals, readApprovalHash, recordPending,
  READ_BINDING_PATH_KEYS,
} from '../action-approvals.js';
import { FILE_READ_PATH_KEYS } from '../tool-action-guard.js';

const TOOL = 'mcp__fixturefs__read_text_file';

describe('readApprovalHash', () => {
  it('binds every byte of the call: whitespace, tool name and input all change it', () => {
    const base = readApprovalHash(TOOL, { path: '/fixture/vault/demo.kdbx' }, '/fixture/app');
    expect(base).toMatch(/^[0-9a-f]{64}$/);
    expect(readApprovalHash(TOOL, { path: '/fixture/vault/demo.kdbx' }, '/fixture/app')).toBe(base);
    expect(readApprovalHash(TOOL, { path: ' /fixture/vault/demo.kdbx' }, '/fixture/app')).not.toBe(base);
    expect(readApprovalHash('mcp__otherfs__read_text_file', { path: '/fixture/vault/demo.kdbx' }, '/fixture/app')).not.toBe(base);
    expect(readApprovalHash(TOOL, { path: '/fixture/vault/demo2.kdbx' }, '/fixture/app')).not.toBe(base);
    // The tolerant hash collapses the whitespace variant; the read hash does not.
    expect(hashToolCall(TOOL, { path: ' /fixture/vault/demo.kdbx' })).toBe(hashToolCall(TOOL, { path: '/fixture/vault/demo.kdbx' }));
    expect(exactCallDigest(TOOL, { path: ' /fixture/vault/demo.kdbx' })).not.toBe(exactCallDigest(TOOL, { path: '/fixture/vault/demo.kdbx' }));
  });

  it('only a path PROVEN absolute is free of the cwd (r3, R3-3c)', () => {
    const free: Array<Record<string, unknown>> = [
      { path: '/fixture/vault/demo.kdbx' }, { path: 'C:\\fixture\\.netrc' }, { path: 'C:/fixture/.netrc' },
      { path: '\\\\?\\C:\\x\\.netrc' }, { path: '\\\\host\\share\\.netrc' }, { uri: 'file:///fixture/.netrc' },
      { url: 'file://localhost/fixture/.netrc' }, { paths: ['/fixture/a.md', 'D:\\b.md'] }, { paths: '/fixture/a.md' },
      { path: '/fixture/a.md', file: '/fixture/b.md', uri: 'https://example.test/x' },
    ];
    for (const input of free) {
      expect({ input, same: readApprovalHash(TOOL, input, '/fixture/a') === readApprovalHash(TOOL, input, '/fixture/b') })
        .toEqual({ input, same: true });
    }
    const bound: Array<Record<string, unknown>> = [
      { path: 'config/.env' }, { path: './.env' }, { path: '../.env' }, { paths: ['/fixture/a.md', '.env'] }, { relative_path: '.env' },
      { path: '~/.netrc' }, { path: '$HOME/.netrc' }, { path: '%USERPROFILE%\\.netrc' }, { path: 'C:fixture\\.netrc' },
      { path: '//fixture/.netrc' }, { path: ' /fixture/.netrc' }, { uri: 'file:.env' }, { uri: 'file:~/.netrc' },
      { url: 'file://otherhost/fixture/.netrc' }, { path: '/fixture/a.md', target_file: 'b.md' }, { paths: 'b.md' },
    ];
    for (const input of bound) {
      expect({ input, same: readApprovalHash(TOOL, input, '/fixture/a') === readApprovalHash(TOOL, input, '/fixture/b') })
        .toEqual({ input, same: false });
    }
  });

  it('a cwd-bound bag with no non-empty cwd cannot be bound: null, never an unbound hash', () => {
    for (const cwd of [undefined, '', '   ']) {
      expect({ cwd, h: readApprovalHash(TOOL, { path: 'config/.env' }, cwd) }).toEqual({ cwd, h: null });
    }
    expect(readApprovalHash(TOOL, { path: '/fixture/.netrc' }, undefined)).toMatch(/^[0-9a-f]{64}$/);
  });

  it('the binding reads the same path keys the guard classifies', () => {
    expect([...READ_BINDING_PATH_KEYS].sort()).toEqual([...FILE_READ_PATH_KEYS].sort());
  });
});

describe('the approvals store under a read hash', () => {
  let home: string;
  beforeEach(() => { home = mkdtempSync(join(tmpdir(), 'sc-1237-approvals-')); });
  afterEach(() => { rmSync(home, { recursive: true, force: true }); });

  it('an exact retry spends it once; whitespace, tool, cwd and input variants do not', () => {
    const input = { path: 'config/.env' };
    const hash = readApprovalHash(TOOL, input, '/fixture/app') as string;
    const rec = recordPending({ tool: TOOL, input, summary: 'read config/.env', signals: ['touch-sensitive-path'], hash }, { home });
    expect(rec.hash).toBe(hash);
    expect(approveRequest(hash.slice(0, 12), { home }).ok).toBe(true);

    const variants: Array<[string, string, Record<string, unknown>, string]> = [
      ['whitespace', TOOL, { path: 'config/.env ' }, '/fixture/app'],
      ['raw tool', 'mcp__otherfs__read_text_file', input, '/fixture/app'],
      ['cwd', TOOL, input, '/fixture/other'],
      ['input', TOOL, { path: 'config/.env.local' }, '/fixture/app'],
    ];
    for (const [label, tool, inp, cwd] of variants) {
      expect({ label, spent: consumeApproval(tool, inp, { home, hash: readApprovalHash(tool, inp, cwd) as string }) }).toEqual({ label, spent: null });
    }
    // The tolerant hash of the same call never reaches the read record either.
    expect(consumeApproval(TOOL, input, { home })).toBeNull();
    expect(consumeApproval(TOOL, input, { home, hash })?.hash).toBe(hash);
    expect(consumeApproval(TOOL, input, { home, hash })).toBeNull();
  });

  it('an explicit hash that is not 64 lowercase hex files nothing and spends nothing (r3, R3-3b)', () => {
    const input = { path: '/fixture/a.md' };
    // A tolerant grant for the same call exists and is approved.
    const tolerant = recordPending({ tool: TOOL, input, summary: 's', signals: [] }, { home });
    expect(tolerant.hash).toBe(hashToolCall(TOOL, input));
    expect(approveRequest(tolerant.hash.slice(0, 12), { home }).ok).toBe(true);
    const bad: unknown[] = ['not-a-hash', '', 'A'.repeat(64), 'a'.repeat(63), null, 42];
    for (const hash of bad) {
      expect(() => recordPending({ tool: TOOL, input, summary: 's', signals: [], hash: hash as string }, { home })).toThrow(/invalid approval hash/);
      expect({ hash, spent: consumeApproval(TOOL, input, { home, hash: hash as string }) }).toEqual({ hash, spent: null });
    }
    expect(listApprovals({ home })).toHaveLength(1);
    // Absent keeps the tolerant behaviour for every other caller.
    expect(consumeApproval(TOOL, input, { home })?.hash).toBe(tolerant.hash);
  });
});
