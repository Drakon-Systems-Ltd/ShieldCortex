/**
 * read-secret-file, Option B (PR #1237 r2 P2-a, r3 R3-3, r4 R4-2): a one-shot
 * approval of a read-origin card is filed and spent under `readApprovalHash`,
 * which binds the exact call digest (no whitespace collapse) AND the session
 * directory, for every path spelling. With no non-empty cwd there is no hash
 * at all, and an explicit malformed hash is refused rather than read as a
 * request for the tolerant hash. The tolerant `hashToolCall` is unchanged for
 * every other caller. Every path is fabricated.
 */
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { createHash } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  approveRequest, consumeApproval, exactCallDigest, hashToolCall, listApprovals, readApprovalHash, recordPending,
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

  // r4 (R4-2): no spelling is proof the reader resolves it the same way from
  // another directory, so an absolute, drive, `/proc/<id>/cwd` or relative
  // path is bound to the cwd exactly like any other.
  const SPELLINGS: Array<Record<string, unknown>> = [
    { path: '/fixture/vault/demo.kdbx' }, { path: 'C:/fixture/vault/demo.kdbx' }, { path: 'C:\\fixture\\vault\\demo.kdbx' },
    { path: '/proc/self/cwd/vault/demo.kdbx' }, { path: 'vault/demo.kdbx' }, { path: '\\\\host\\share\\vault\\demo.kdbx' },
    { uri: 'file:///fixture/vault/demo.kdbx' }, { paths: ['/fixture/a.md', 'D:\\b.md'] }, { path: '~/vault/demo.kdbx' },
  ];

  it('every path spelling is bound to the session directory (r4, R4-2)', () => {
    for (const input of SPELLINGS) {
      const a = readApprovalHash(TOOL, input, '/fixture/a');
      expect({ input, a }).toEqual({ input, a: expect.stringMatching(/^[0-9a-f]{64}$/) });
      expect({ input, same: a === readApprovalHash(TOOL, input, '/fixture/b') }).toEqual({ input, same: false });
    }
  });

  it('with no non-empty cwd nothing can be bound: null for every spelling, never an unbound hash (r4, R4-2)', () => {
    for (const input of SPELLINGS) {
      for (const cwd of [undefined, '', '   ']) {
        expect({ input, cwd, h: readApprovalHash(TOOL, input, cwd) }).toEqual({ input, cwd, h: null });
      }
    }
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

  it('an absolute, drive, /proc cwd or relative read spends once in its own cwd and never from another (r4, R4-2)', () => {
    const inputs: Array<Record<string, unknown>> = [
      { path: '/fixture/vault/demo.kdbx' }, { path: 'C:/fixture/vault/demo.kdbx' }, { path: '/proc/self/cwd/vault/demo.kdbx' }, { path: 'vault/demo.kdbx' },
    ];
    for (const input of inputs) {
      const hash = readApprovalHash(TOOL, input, '/fixture/app') as string;
      recordPending({ tool: TOOL, input, summary: 's', signals: ['touch-sensitive-path'], hash }, { home });
      expect(approveRequest(hash.slice(0, 12), { home }).ok).toBe(true);
      const other = readApprovalHash(TOOL, input, '/fixture/other') as string;
      expect({ input, spent: consumeApproval(TOOL, input, { home, hash: other }) }).toEqual({ input, spent: null });
      expect({ input, spent: consumeApproval(TOOL, input, { home, hash })?.hash }).toEqual({ input, spent: hash });
      expect({ input, spent: consumeApproval(TOOL, input, { home, hash }) }).toEqual({ input, spent: null });
    }
  });

  it('the domain tag moved to v2: a record filed under the r3 cwd-free binding is never spent (r4, R4-2)', () => {
    const input = { path: '/fixture/vault/demo.kdbx' };
    const v1 = createHash('sha256').update(JSON.stringify(['shieldcortex-read-approval/v1', exactCallDigest(TOOL, input), null]), 'utf8').digest('hex');
    recordPending({ tool: TOOL, input, summary: 's', signals: ['touch-sensitive-path'], hash: v1 }, { home });
    expect(approveRequest(v1.slice(0, 12), { home }).ok).toBe(true);
    for (const cwd of ['/fixture/a', '/fixture/b']) {
      const h = readApprovalHash(TOOL, input, cwd) as string;
      expect(h).not.toBe(v1);
      expect({ cwd, spent: consumeApproval(TOOL, input, { home, hash: h }) }).toEqual({ cwd, spent: null });
    }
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
