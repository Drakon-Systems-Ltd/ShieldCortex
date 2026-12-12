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
import * as crossPlane from '../defence/iron-dome/session-lease-cross-plane.js';

type Holder = { pid: number; verified: boolean };
type HolderOpts = {
  parentPid?: number; read?: (pid: number) => Ancestor | null; maxHops?: number;
  platform?: string; viewIsOwn?: () => boolean; isHarness?: (cmdline: Uint8Array) => boolean;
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
type ProcRow = { ppid: number; argv: string[]; comm?: string; raw?: Buffer };
const procTable = (rows: Record<number, ProcRow>) => (p: string) => {
  const m = /^\/proc\/(\d+)\/(stat|cmdline)$/.exec(p);
  const row = m ? rows[Number(m[1])] : undefined;
  if (!m || !row) throw Object.assign(new Error(`ENOENT ${p}`), { code: 'ENOENT' });
  return m[2] === 'stat'
    ? `${m[1]} (${row.comm ?? 'node'}) S ${row.ppid} ${m[1]} ${m[1]} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 777 0 0`
    : (row.raw ?? Buffer.from(`${row.argv.join('\0')}\0`));
};
// r7: the hook hands the walk the cross-plane module's recogniser; the tests
// use the same export. Read loosely so this file still loads on a tree that
// predates it (there every boundary case fails by assertion, not import).
const isClaudeLaunchShape = (crossPlane as unknown as { isClaudeLaunchShape?: (argv: unknown) => boolean }).isClaudeLaunchShape
  ?? (() => false);
// r8: what the hook actually hands the walk — the bridge's lossless decoding
// of the RAW cmdline bytes, then the same shape recogniser.
const cmdlineExport = (crossPlane as unknown as { isClaudeLaunchCmdline?: (raw: unknown) => boolean }).isClaudeLaunchCmdline;
const isClaudeLaunchCmdline = cmdlineExport ?? (() => false);
// The recogniser the INSTALLED HOOK of this tree loads (pre-tool-hook.mjs
// loadHarnessRecogniser): r8's isClaudeLaunchCmdline; on an r7 tree, which
// predates it, isClaudeLaunchShape (the hook passed it the walk's argv). So
// on an r7 tree the boundary cases below model what that hook really did,
// not a stub that refuses everything.
const hookRecogniser = (cmdlineExport ?? isClaudeLaunchShape) as (c: Uint8Array) => boolean;
const readerHolder = (rows: Record<number, ProcRow>, parentPid: number,
  isHarness: ((cmdline: Uint8Array) => boolean) | undefined = hookRecogniser) => {
  const read = (pid: number) => r6.readAncestor(pid, procTable(rows));
  return holderOf({ parentPid, read, platform: 'linux', viewIsOwn: () => true, isHarness });
};

describe('#854 r6 — a readable candidate whose parent is PID 1 is a valid stopping point (reader boundary)', () => {
  const linuxIt = process.platform === 'linux' ? it : it.skip;

  linuxIt('the reader returns a readable row whose parent is PID 1 (it is not "unreadable")', () => {
    expect(r6.readAncestor(9000001, procTable({ 9000001: { ppid: 1, argv: ['/usr/bin/node', '/srv/harness.mjs'] } })))
      .toEqual({ ppid: 1, argv: ['/usr/bin/node', '/srv/harness.mjs'], cmdline: Buffer.from('/usr/bin/node\0/srv/harness.mjs\0') });
  });

  // r7 (changed expectation): a harness at the init boundary must be
  // MATCH a recognised Claude CLI argv shape — r6 accepted `node /srv/harness.mjs`.
  linuxIt('a persistent, claude-shaped harness whose parent is PID 1 is the verified holder', () => {
    expect(readerHolder({ 9000001: { ppid: 1, argv: ['/usr/bin/node', '/srv/bin/claude', '-p'] } }, 9000001))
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

// #854 r7 (Sol B-1 at 482b6367): a positive argv-shape match at the init
// boundary. Not being on the transient list is not identification: where the
// candidate's parent is PID 1 (or 0), only a recognised Claude CLI launch
// shape — the cross-plane module's own recogniser, shape only — is the
// harness. Everything else there stays unverified (the hook then records no
// pid). Away from the boundary the walk is unchanged.
describe('#854 r7 — at the init boundary only a harness whose argv matches a recognised Claude CLI shape is evidence', () => {
  const linuxIt = process.platform === 'linux' ? it : it.skip;
  const at = (ppid: number, argv: string[]) => readerHolder({ 9000001: { ppid, argv } }, 9000001);

  linuxIt('positive controls: native `claude`, `node …/claude`, `node …/@anthropic-ai/claude-code/cli.js` with parent PID 1 are verified', () => {
    expect(at(1, ['/usr/local/bin/claude'])).toEqual({ pid: 9000001, verified: true });
    expect(at(1, ['/usr/bin/node', '/home/u/.npm/bin/claude', '-p', '--session-id', 'x'])).toEqual({ pid: 9000001, verified: true });
    expect(at(1, ['node', '/usr/lib/node_modules/@anthropic-ai/claude-code/cli.js'])).toEqual({ pid: 9000001, verified: true });
  });

  const negatives: Array<[string, string[]]> = [
    ['a fish `-c` wrapper (not on the transient list)', ['/usr/bin/fish', '-c', 'claude -p']],
    ['a bash `-c` wrapper', ['/bin/bash', '-c', 'claude -p; true']],
    ['the hook launcher under a versioned node basename', ['/opt/node/bin/node24', '/usr/lib/node_modules/shieldcortex/dist/index.js', 'hook', 'pre-tool']],
    ['an unknown binary', ['/opt/acme/bin/harness', '--serve']],
    ['node running some other script', ['/usr/bin/node', '/srv/harness.mjs']],
    ['a versioned node running the claude script (shape is exact)', ['/opt/node/bin/node24', '/srv/bin/claude']],
  ];
  for (const [what, argv] of negatives) {
    linuxIt(`negative at PPID 1 — ${what}: unverified (the hook records no pid)`, () => {
      expect(at(1, argv)).toEqual({ pid: 9000001, verified: false });
    });
  }

  linuxIt('PPID 0 (a parent outside this namespace) is the boundary too: an unknown program is unverified; a claude-shaped one is verified', () => {
    expect(at(0, ['/opt/acme/bin/harness'])).toEqual({ pid: 9000001, verified: false });
    expect(at(0, ['/usr/local/bin/claude'])).toEqual({ pid: 9000001, verified: true });
  });

  linuxIt('parentLink 0 is never a usable next hop: a transient candidate whose parent is 0 stops unverified, and pid 0 is never read', () => {
    const reads: number[] = [];
    const table = procTable({ 9000002: { ppid: 0, argv: ['/bin/sh', '-c', 'x'] } });
    const read = (pid: number) => { reads.push(pid); return r6.readAncestor(pid, table); };
    expect(holderOf({ parentPid: 9000002, read, platform: 'linux', viewIsOwn: () => true, isHarness: hookRecogniser }))
      .toEqual({ pid: 9000002, verified: false });
    expect(reads).toEqual([9000002]);
  });

  linuxIt('fail closed: with no recogniser (an older dist) or one that throws, even a claude-shaped harness at the boundary is unverified', () => {
    const row = { 9000001: { ppid: 1, argv: ['/usr/local/bin/claude'] } };
    const read = (pid: number) => r6.readAncestor(pid, procTable(row));
    expect(holderOf({ parentPid: 9000001, read, platform: 'linux', viewIsOwn: () => true })).toEqual({ pid: 9000001, verified: false });
    expect(holderOf({ parentPid: 9000001, read, platform: 'linux', viewIsOwn: () => true, isHarness: () => { throw new Error('x'); } }))
      .toEqual({ pid: 9000001, verified: false });
  });

  linuxIt('control: away from the boundary the walk is unchanged — a non-Claude persistent ancestor with a real parent is verified', () => {
    expect(readerHolder({ 9000001: { ppid: 9000000, argv: ['/opt/acme/bin/harness'] } }, 9000001)).toEqual({ pid: 9000001, verified: true });
    const read = (pid: number) => r6.readAncestor(pid, procTable({ 9000001: { ppid: 9000000, argv: ['/opt/acme/bin/harness'] } }));
    expect(holderOf({ parentPid: 9000001, read, platform: 'linux', viewIsOwn: () => true })).toEqual({ pid: 9000001, verified: true });
  });

  linuxIt('control: an unauthenticated view is never evidence, even for a claude-shaped harness at the boundary', () => {
    const read = (pid: number) => r6.readAncestor(pid, procTable({ 9000001: { ppid: 1, argv: ['/usr/local/bin/claude'] } }));
    expect(holderOf({ parentPid: 9000001, read, platform: 'linux', viewIsOwn: () => false, isHarness: hookRecogniser }))
      .toEqual({ pid: 9000001, verified: false });
  });

  it('the recogniser is the cross-plane module\'s (shape only, malformed input is false)', () => {
    expect(isClaudeLaunchShape(['claude'])).toBe(true);
    expect(isClaudeLaunchShape(['/bin/sh', '-c', 'claude'])).toBe(false);
    expect(isClaudeLaunchShape([])).toBe(false);
    expect(isClaudeLaunchShape('claude')).toBe(false);
    expect(isClaudeLaunchShape([1, 2])).toBe(false);
  });
});

// #854 r8 (Sol B-1 at 127f6a14): the init-boundary check classifies the RAW
// /proc/<pid>/cmdline bytes through the bridge's lossless decoding
// (splitCmdline: NUL-terminated, valid UTF-8, every position kept). The
// walk's legacy split drops empty slots and accepts an unterminated sample;
// at the boundary an ambiguous read must never become a match. Every case
// enters through the raw reader (readAncestor over fake procfs bytes).
describe('#854 r8 — at the init boundary the candidate is classified from a lossless cmdline read', () => {
  const linuxIt = process.platform === 'linux' ? it : it.skip;
  const rawAt = (ppid: number, raw: Buffer, argv: string[] = ['claude']) =>
    readerHolder({ 9000001: { ppid, argv, raw } }, 9000001);

  linuxIt('control: a well-formed claude argv (NUL-terminated, valid UTF-8, no empty slot) is verified', () => {
    expect(rawAt(1, Buffer.from('/usr/bin/node\0/srv/bin/claude\0-p\0'))).toEqual({ pid: 9000001, verified: true });
    expect(rawAt(1, Buffer.from('/usr/local/bin/claude\0'))).toEqual({ pid: 9000001, verified: true });
  });

  const ambiguous: Array<[string, Buffer]> = [
    ['an empty LEADING slot (the lossy split would read argv[0] = claude)', Buffer.from('\0/usr/local/bin/claude\0-p\0')],
    ['an empty slot after the program (the lossy split would drop it)', Buffer.from('/usr/local/bin/claude\0\0-p\0')],
    ['an empty slot between node and the claude script', Buffer.from('/usr/bin/node\0\0/srv/bin/claude\0')],
    ['an UNTERMINATED sample (no final NUL)', Buffer.from('/usr/local/bin/claude\0-p')],
    ['invalid UTF-8', Buffer.concat([Buffer.from('/usr/local/bin/claude\0'), Buffer.from([0xff, 0xfe]), Buffer.from('\0')])],
    ['an empty read', Buffer.alloc(0)],
  ];
  for (const [what, raw] of ambiguous) {
    linuxIt(`ambiguous read at PPID 1 — ${what}: unverified (the hook records no pid)`, () => {
      expect(rawAt(1, raw)).toEqual({ pid: 9000001, verified: false });
    });
  }

  linuxIt('the same ambiguity at PPID 0 is unverified too', () => {
    expect(rawAt(0, Buffer.from('\0/usr/local/bin/claude\0'))).toEqual({ pid: 9000001, verified: false });
    expect(rawAt(0, Buffer.from('/usr/local/bin/claude'))).toEqual({ pid: 9000001, verified: false });
  });

  linuxIt('a row with no raw bytes (an injected or non-procfs read) does not match at the boundary', () => {
    const read = () => ({ ppid: 1, argv: ['/usr/local/bin/claude'] });
    expect(holderOf({ parentPid: 9000001, read, platform: 'linux', viewIsOwn: () => true, isHarness: hookRecogniser }))
      .toEqual({ pid: 9000001, verified: false });
  });

  linuxIt('the boundary check never sees the lossy argv: a recogniser handed bytes only', () => {
    const seen: unknown[] = [];
    const isHarness = (c: Uint8Array) => { seen.push(c); return isClaudeLaunchCmdline(c); };
    readerHolder({ 9000001: { ppid: 1, argv: ['x'], raw: Buffer.from('/usr/local/bin/claude\0') } }, 9000001, isHarness);
    expect(seen).toHaveLength(1);
    expect(ArrayBuffer.isView(seen[0])).toBe(true);
  });

  linuxIt('control: away from the boundary the legacy walk is unchanged (an ambiguous read with a real parent is still verified)', () => {
    expect(rawAt(9000000, Buffer.from('\0/opt/acme/bin/harness\0'), ['/opt/acme/bin/harness']))
      .toEqual({ pid: 9000001, verified: true });
  });

  it('isClaudeLaunchCmdline is the bridge decoding: shape on a clean read, false on any ambiguity or non-bytes', () => {
    expect(isClaudeLaunchCmdline(Buffer.from('claude\0'))).toBe(true);
    expect(isClaudeLaunchCmdline(new Uint8Array(Buffer.from('node\0/a/claude\0')))).toBe(true);
    expect(isClaudeLaunchCmdline(Buffer.from('claude'))).toBe(false);
    expect(isClaudeLaunchCmdline(Buffer.from('\0claude\0'))).toBe(false);
    expect(isClaudeLaunchCmdline(Buffer.from('claude\0\0'))).toBe(false);
    expect(isClaudeLaunchCmdline(Buffer.from('/bin/sh\0-c\0claude\0'))).toBe(false);
    expect(isClaudeLaunchCmdline(['claude'])).toBe(false);
    expect(isClaudeLaunchCmdline('claude\0')).toBe(false);
  });
});
