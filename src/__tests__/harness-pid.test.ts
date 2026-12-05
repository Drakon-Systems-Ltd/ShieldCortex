import { describe, expect, it } from '@jest/globals';
// The hook imports this published .mjs file directly; keep the tests on the same module.
// @ts-ignore no declaration is emitted for scripts outside the TS build
import { resolveHarnessPid } from '../../scripts/lib/harness-pid.mjs';

type Ancestor = { ppid: number; argv: string[] };
const walk = (rows: Record<number, Ancestor | null>, hops = 8) =>
  resolveHarnessPid(40, (pid: number) => rows[pid] ?? null, hops);

describe('#553 harness pid ancestor walk', () => {
  it('skips a shell invoked with -c and stops at the harness', () => {
    expect(walk({
      40: { ppid: 30, argv: ['/bin/dash', '-c', 'node dist/index.js hook pre-tool'] },
      30: { ppid: 20, argv: ['/usr/bin/claude', 'session'] },
    })).toBe(30);
  });

  it('skips the ShieldCortex launcher and shell but stops at another node process', () => {
    expect(walk({
      40: { ppid: 30, argv: ['/usr/bin/node', '/app/dist/index.js', 'hook', 'pre-tool'] },
      30: { ppid: 20, argv: ['/bin/sh', '-c', 'shieldcortex hook pre-tool'] },
      20: { ppid: 10, argv: ['/usr/bin/node', '/app/harness.mjs'] },
    })).toBe(20);
  });

  it('bounds the walk and returns the parent when the process table is unreadable', () => {
    const rows = {
      40: { ppid: 30, argv: ['/bin/bash', '-lc', 'command'] },
      30: { ppid: 20, argv: ['/bin/ash', '-c', 'command'] },
    };
    expect(walk(rows, 1)).toBe(30);
    expect(walk({ 40: null })).toBe(40);
    expect(resolveHarnessPid(1, () => null)).toBe(process.pid);
  });
});

// #854 r5 (Sol SF-1, Opus N-6): the installed hook's harness pid is EVIDENCE
// only when its ancestry walk ran through a procfs authenticated as this pid
// namespace's own, and stopped at a persistent ancestor. The namespace import
// keeps this file loadable on a tree that predates resolveHarnessHolder; there
// the hook recorded the walk's answer as reapable evidence ALWAYS, which is
// what the fallback models — so each case fails there by assertion.
// @ts-ignore no declaration is emitted for scripts outside the TS build
import * as harness from '../../scripts/lib/harness-pid.mjs';

type Holder = { pid: number; verified: boolean };
type HolderOpts = {
  parentPid?: number; read?: (pid: number) => Ancestor | null; maxHops?: number;
  platform?: string; viewIsOwn?: () => boolean;
};
const h = harness as unknown as {
  resolveHarnessPid: (p?: number, r?: unknown, m?: number) => number;
  resolveHarnessHolder?: (o: HolderOpts) => Holder;
  procfsViewIsOwn?: (read: () => string, pid?: number) => boolean;
};
const holderOf = (o: HolderOpts): Holder => (h.resolveHarnessHolder
  ? h.resolveHarnessHolder(o)
  : { pid: h.resolveHarnessPid(o.parentPid, o.read, o.maxHops), verified: true });
const viewIsOwn = (status: string, pid: number): boolean => (h.procfsViewIsOwn ? h.procfsViewIsOwn(() => status, pid) : true);

const SHELL_TO_HARNESS: Record<number, Ancestor | null> = {
  40: { ppid: 30, argv: ['/bin/dash', '-c', 'node dist/index.js hook pre-tool'] },
  30: { ppid: 20, argv: ['/usr/bin/claude', 'session'] },
};
const linuxHolder = (rows: Record<number, Ancestor | null>, own: boolean, hops = 8) =>
  holderOf({ parentPid: 40, read: (pid) => rows[pid] ?? null, maxHops: hops, platform: 'linux', viewIsOwn: () => own });

describe('#854 r5 — the harness pid is evidence only through an authenticated view (SF-1)', () => {
  it('NSpid with two entries is not this namespace\'s view, even when the numbers coincide', () => {
    expect(viewIsOwn('Name:\tnode\nNSpid:\t4242\t4242\n', 4242)).toBe(false);
  });

  it('NSpid with one entry but a different number is not this namespace\'s view', () => {
    expect(viewIsOwn('Name:\tnode\nNSpid:\t17\n', 4242)).toBe(false);
  });

  it('no NSpid line at all (an old kernel) is not an authenticated view', () => {
    expect(viewIsOwn('Name:\tnode\nPid:\t4242\n', 4242)).toBe(false);
  });

  it('control: NSpid with exactly this pid is this namespace\'s view', () => {
    expect(viewIsOwn('Name:\tnode\nNSpid:\t4242\n', 4242)).toBe(true);
  });

  it('an unauthenticated view: the walk\'s answer is kept for identity but is NOT evidence', () => {
    expect(linuxHolder(SHELL_TO_HARNESS, false)).toEqual({ pid: 30, verified: false });
  });

  it('an ancestor that cannot be read: the harness is not identified', () => {
    expect(linuxHolder({ 40: { ppid: 30, argv: ['/bin/sh', '-c', 'x'] } }, true)).toEqual({ pid: 30, verified: false });
    expect(linuxHolder({}, true)).toEqual({ pid: 40, verified: false });
  });

  it('a transient ancestor with no valid parent: the harness is not identified', () => {
    expect(linuxHolder({ 40: { ppid: 1, argv: ['/bin/sh', '-c', 'x'] } }, true)).toEqual({ pid: 40, verified: false });
  });

  it('the walk runs out of hops on transient ancestors: the harness is not identified', () => {
    const rows = {
      40: { ppid: 30, argv: ['/bin/bash', '-lc', 'command'] },
      30: { ppid: 20, argv: ['/bin/ash', '-c', 'command'] },
    };
    expect(linuxHolder(rows, true, 1)).toEqual({ pid: 30, verified: false });
  });

  it('control (#553): an authenticated view that reaches a persistent harness is evidence, same pid as today', () => {
    expect(linuxHolder(SHELL_TO_HARNESS, true)).toEqual({ pid: 30, verified: true });
    expect(linuxHolder(SHELL_TO_HARNESS, true).pid).toBe(walk(SHELL_TO_HARNESS));
  });

  it('control: off Linux the walk keeps today\'s behaviour (no namespaces; legacy liveness)', () => {
    expect(holderOf({ parentPid: 40, read: (pid) => SHELL_TO_HARNESS[pid] ?? null, platform: 'darwin', viewIsOwn: () => false }))
      .toEqual({ pid: 30, verified: true });
  });
});

// #854 r6 (Sol B-1, hosted CI): the READER boundary. A readable row whose
// parent is PID 1 (a harness started by init or a service manager, or
// reparented there — every orphan on a host with no child subreaper, e.g. a
// CI runner) is a real candidate; only the walk decides whether to go on, and
// it never steps to PID 1 itself. The reader is driven through an injected
// file reader so the table rows are exact; the pids are above any pid_max, so
// no real process is read by mistake.
const r6 = harness as unknown as { readAncestor: (pid: number, readFile?: (p: string, enc?: string) => string | Buffer) => Ancestor | null };
const procTable = (rows: Record<number, { ppid: number; argv: string[]; comm?: string }>) => (p: string) => {
  const m = /^\/proc\/(\d+)\/(stat|cmdline)$/.exec(p);
  const row = m ? rows[Number(m[1])] : undefined;
  if (!m || !row) throw Object.assign(new Error(`ENOENT ${p}`), { code: 'ENOENT' });
  return m[2] === 'stat'
    ? `${m[1]} (${row.comm ?? 'node'}) S ${row.ppid} ${m[1]} ${m[1]} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0`
    : Buffer.from(`${row.argv.join('\0')}\0`);
};
const readerHolder = (rows: Record<number, { ppid: number; argv: string[] }>, parentPid: number) => {
  const read = (pid: number) => r6.readAncestor(pid, procTable(rows));
  return holderOf({ parentPid, read, platform: 'linux', viewIsOwn: () => true });
};

describe('#854 r6 — a readable candidate whose parent is PID 1 is a valid stopping point (reader boundary)', () => {
  const linuxIt = process.platform === 'linux' ? it : it.skip;

  linuxIt('the reader returns a readable row whose parent is PID 1 (it is not "unreadable")', () => {
    expect(r6.readAncestor(9000001, procTable({ 9000001: { ppid: 1, argv: ['/usr/bin/node', '/srv/harness.mjs'] } })))
      .toEqual({ ppid: 1, argv: ['/usr/bin/node', '/srv/harness.mjs'] });
  });

  linuxIt('a persistent harness whose parent is PID 1 is the verified holder', () => {
    expect(readerHolder({ 9000001: { ppid: 1, argv: ['/usr/bin/node', '/srv/harness.mjs'] } }, 9000001))
      .toEqual({ pid: 9000001, verified: true });
  });

  linuxIt('the same through a transient shell and launcher: the walk stops at the PID-1-parented harness', () => {
    expect(readerHolder({
      9000003: { ppid: 9000002, argv: ['/usr/bin/node', '/app/dist/index.js', 'hook', 'pre-tool'] },
      9000002: { ppid: 9000001, argv: ['/bin/sh', '-c', 'shieldcortex hook pre-tool'] },
      9000001: { ppid: 1, argv: ['/usr/bin/claude', '--session-id', 'x'] },
    }, 9000003)).toEqual({ pid: 9000001, verified: true });
  });

  linuxIt('control: a TRANSIENT candidate whose parent is PID 1 has no usable next hop — unverified, never PID 1', () => {
    const held = readerHolder({ 9000002: { ppid: 1, argv: ['/bin/sh', '-c', 'shieldcortex hook pre-tool'] } }, 9000002);
    expect(held).toEqual({ pid: 9000002, verified: false });
    expect(readerHolder({ 9000003: { ppid: 1, argv: ['/usr/bin/node', '/app/dist/index.js', 'hook', 'pre-tool'] } }, 9000003))
      .toEqual({ pid: 9000003, verified: false });
  });

  linuxIt('control: a row that cannot be read is still unreadable (null), and the walk never reads PID 1', () => {
    const reads: number[] = [];
    const table = procTable({ 9000002: { ppid: 1, argv: ['/bin/sh', '-c', 'x'] } });
    const read = (pid: number) => { reads.push(pid); return r6.readAncestor(pid, table); };
    expect(r6.readAncestor(9000009, table)).toBeNull();
    holderOf({ parentPid: 9000002, read, platform: 'linux', viewIsOwn: () => true });
    expect(reads).not.toContain(1);
  });
});
