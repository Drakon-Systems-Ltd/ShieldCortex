/**
 * read-secret-file, Option B (PR #1237 r2, P2-a): a one-shot approval of a
 * read-origin card is filed and spent under `readApprovalHash`, which binds
 * the exact call digest (no whitespace collapse) and, for a relative path,
 * the session cwd. The tolerant `hashToolCall` is unchanged for every other
 * verdict. Every path is fabricated.
 */
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  approveRequest, consumeApproval, exactCallDigest, hashToolCall, readApprovalHash, recordPending,
} from '../action-approvals.js';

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

  it('an absolute or home path is not bound to the cwd; a relative path is', () => {
    for (const p of ['/fixture/vault/demo.kdbx', '~/.netrc', '$HOME/.netrc', 'C:\\fixture\\.netrc', '\\\\?\\C:\\x\\.netrc', 'file:///fixture/.netrc']) {
      expect({ p, same: readApprovalHash(TOOL, { path: p }, '/fixture/a') === readApprovalHash(TOOL, { path: p }, '/fixture/b') })
        .toEqual({ p, same: true });
    }
    for (const input of [{ path: 'config/.env' }, { path: './.env' }, { path: '../.env' }, { paths: ['/fixture/a.md', '.env'] }, { relative_path: '.env' }]) {
      expect({ input, same: readApprovalHash(TOOL, input, '/fixture/a') === readApprovalHash(TOOL, input, '/fixture/b') })
        .toEqual({ input, same: false });
    }
  });
});

describe('the approvals store under a read hash', () => {
  let home: string;
  beforeEach(() => { home = mkdtempSync(join(tmpdir(), 'sc-1237-approvals-')); });
  afterEach(() => { rmSync(home, { recursive: true, force: true }); });

  it('an exact retry spends it once; whitespace, tool, cwd and input variants do not', () => {
    const input = { path: 'config/.env' };
    const hash = readApprovalHash(TOOL, input, '/fixture/app');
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
      expect({ label, spent: consumeApproval(tool, inp, { home, hash: readApprovalHash(tool, inp, cwd) }) }).toEqual({ label, spent: null });
    }
    // The tolerant hash of the same call never reaches the read record either.
    expect(consumeApproval(TOOL, input, { home })).toBeNull();
    expect(consumeApproval(TOOL, input, { home, hash })?.hash).toBe(hash);
    expect(consumeApproval(TOOL, input, { home, hash })).toBeNull();
  });

  it('a malformed caller hash falls back to the tolerant hash (never a wildcard)', () => {
    const rec = recordPending({ tool: TOOL, input: { path: '/fixture/a.md' }, summary: 's', signals: [], hash: 'not-a-hash' }, { home });
    expect(rec.hash).toBe(hashToolCall(TOOL, { path: '/fixture/a.md' }));
  });
});
