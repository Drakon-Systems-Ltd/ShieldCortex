/**
 * The guard reads more of the scripts a command runs.
 *
 * Two surfaces, one verdict: the first part (8 scripts per text, `sh -c`
 * nesting 2, 12 per call) is judged on its own, then the further scripts are
 * read and judged in groups. The answer is never weaker
 * than the first part's.
 *
 * Classifier input only: nothing here is executed. The marker is `sudo true`,
 * which is harmless and normally asks.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  __furtherJudgingForTest,
  __furtherMergeForTest,
  detectScriptInvocations,
  evaluateToolCall,
  GUARD_PROMPT_ONLY_SIGNALS,
  GUARD_SELF_PROTECTION_SIGNALS,
  MAX_FURTHER_INLINE_RECURSION,
  MAX_FURTHER_SCRIPTS,
  type ToolGuardVerdict,
} from '../tool-action-guard.js';
import { createScriptSourceResolver } from '../script-source-resolver.js';
import { isPreClearable } from '../approval-broker.js';
import { tapTerminalOnlyReason } from '../tap-eligibility.js';
import { autoApproveCovers } from '../../../../plugins/openclaw/interceptor.js';
import { PHASE2_FIXTURES } from './fixtures/adr002/phase2.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MARK = 'sudo true\n';
const OPAQUE = 'opaque-script-invocation';
const ESC = 'privilege-escalation';
const LIMIT = 262_144;
/** An allowed line with a rule name of its own. */
const LOW = 'cp /w/a /w/b\n';
const PUSH = 'git push --force\n';
const GFP = 'git-force-push';
/** A quoted mention of a blocked command: allowed while mentions are told apart. */
const MENTION = "grep 'mkfs.ext4 /dev/sda' /w/log\n";

// These tests are about what is read and how it is judged. The time limit has
// its own suite (guard-script-reads-time.test.ts), so the clock stands still.
const realNow = __furtherJudgingForTest.now;
beforeEach(() => { __furtherJudgingForTest.now = () => 0; });
afterEach(() => { __furtherJudgingForTest.now = realNow; });

type Files = Record<string, string | null>;
const seq = (n: number, from = 1): string[] => Array.from({ length: n }, (_, i) => `bash /w/e${from + i}.sh`);

/** Every `/w/e<n>.sh` is a small harmless script; anything else comes from `files`. */
function run(command: string, files: Files = {}, extra: { isReviewedScript?: (p: string, s: string) => boolean } = {}) {
  const asked: string[] = [];
  let bytes = 0;
  const resolveScriptSource = (p: string): string | null => {
    asked.push(p);
    const src = p in files ? files[p] ?? null : /^\/w\/e\d+\.sh$/.test(p) ? 'echo hi\n' : null;
    bytes += src?.length ?? 0;
    return src;
  };
  const v = evaluateToolCall('Bash', { command }, undefined, { resolveScriptSource, ...extra });
  return { v, asked, bytes };
}
const pad = (n: number): string => 'echo hello world\n'.repeat(Math.floor(n / 17));
const asks = (v: ToolGuardVerdict): void => {
  expect({ decision: v.decision, signals: v.signals }).toEqual({ decision: 'require_approval', signals: [ESC] });
};
const recordedOpaque = (v: ToolGuardVerdict): boolean =>
  v.signals.includes(OPAQUE) || (v.matches ?? []).some(m => m.signal === OPAQUE);

/** `inner` under `n` levels of `sh -c '…'`. */
function nest(inner: string, n: number): string {
  let out = inner;
  for (let i = 0; i < n; i++) out = `sh -c '${out.replace(/'/g, `'\\''`)}'`;
  return out;
}

/** The committed named-pipe row, read from the suite that owns it. */
function namedPipeRow(): string {
  const src = fs.readFileSync(path.join(HERE, 'guard-1005-ph2s-r4.test.ts'), 'utf8');
  const line = src.split('\n').find(l => l.includes("['fifo-telnet-loop-reused', `"));
  const row = line?.split('`')[1];
  if (!row) throw new Error('the committed named-pipe row moved');
  return `${row}\n`;
}

/** The command of a committed corpus row, as one script line. */
function fixtureLine(id: string): string {
  const command = PHASE2_FIXTURES.find(f => f.id === id)?.args?.command;
  if (typeof command !== 'string') throw new Error(`the committed row ${id} moved`);
  return `${command}\n`;
}

describe('scripts named in one text', () => {
  it.each([1, 8, 9, 13, 256])('the marker in script %i asks, with nothing left unread', (at) => {
    const cmds = seq(256);
    cmds[at - 1] = 'bash /w/mark.sh';
    asks(run(cmds.join('\n'), { '/w/mark.sh': MARK }).v);
  });

  it.each([1, 8, 9, 13, 255])('the marker in script %i of a parent script asks', (at) => {
    const cmds = seq(255);                            // the parent itself is the 256th file
    cmds[at - 1] = 'bash /w/mark.sh';
    asks(run('bash /w/parent.sh', { '/w/parent.sh': cmds.join('\n'), '/w/mark.sh': MARK }).v);
  });

  it('the marker in the 14th file, across two parents, asks', () => {
    const { v } = run('bash /w/a.sh; bash /w/b.sh', {
      '/w/a.sh': seq(6).join('\n'),
      '/w/b.sh': [...seq(5, 7), 'bash /w/mark.sh'].join('\n'),
      '/w/mark.sh': MARK,
    });
    // The mark says that the first evaluation stopped at 12 files.
    expect(v).toMatchObject({ decision: 'require_approval', signals: [ESC, OPAQUE] });
  });

  it('script 257 is not read and the record says so', () => {
    const { v, asked } = run([...seq(256), 'bash /w/mark.sh'].join('\n'), { '/w/mark.sh': MARK });
    expect(asked).not.toContain('/w/mark.sh');
    expect(v).toMatchObject({ decision: 'allow', severity: 'sensitive', signals: [OPAQUE] });
    expect(v.reason).not.toMatch(/\/w\/|echo hi/);
    expect(v.matches).toBeUndefined();
  });

  it('exactly 256 scripts followed by ordinary statements is a complete read', () => {
    const { v } = run([...seq(256), 'echo done', 'bash /w/e1.sh'].join('\n'));
    expect(v).toMatchObject({ decision: 'allow', severity: 'benign', signals: [] });
  });

  it('more than 12 small clean scripts, all read, keep the answer of the first evaluation', () => {
    // Two parents, 16 files: the first part alone stops at 12 and marks the call.
    const { v } = run('bash /w/a.sh; bash /w/b.sh', {
      '/w/a.sh': seq(7).join('\n'), '/w/b.sh': seq(7, 8).join('\n'),
    });
    expect(v).toMatchObject({ decision: 'allow', severity: 'sensitive', signals: [OPAQUE] });
    expect(v.reason).toMatch(/not scanned/);
    expect('extraSignals' in v).toBe(false);
  });

  it('a missing further script is recorded', () => {
    const { v } = run([...seq(8), 'bash /w/gone.sh'].join('\n'));
    expect(v).toMatchObject({ decision: 'allow', severity: 'sensitive', signals: [OPAQUE] });
  });
});

describe('`sh -c` nesting', () => {
  it.each([1, 2, 3, 4, 5, 6])('a script run at nesting %i is read', (n) => {
    asks(run(nest('bash /w/mark.sh', n), { '/w/mark.sh': MARK }).v);
  });
  it('nesting 7 is recorded as unread', () => {
    const { v, asked } = run(nest('bash /w/mark.sh', 7), { '/w/mark.sh': MARK });
    expect(asked).toEqual([]);
    expect(v.signals).toEqual([OPAQUE]);
  });
  it('nesting 3 inside a script is read', () => {
    asks(run('bash /w/p.sh', { '/w/p.sh': nest('bash /w/mark.sh', 3), '/w/mark.sh': MARK }).v);
  });
  it('nesting 3 with no reader is answered by the first evaluation alone', () => {
    const v = evaluateToolCall('Bash', { command: nest('bash /w/mark.sh', 3) });
    expect(v).toMatchObject({ decision: 'allow', signals: [] });
  });
});

describe('one file, two interpreters', () => {
  it.each(['node /w/x; bash /w/x', 'bash /w/x; node /w/x', 'python3 /w/x; bash /w/x'])('%s is read as both', (command) => {
    const { v, asked } = run(command, { '/w/x': MARK });
    asks(v);
    expect(asked).toEqual(['/w/x']);
  });
  it('the same file in the same language twice is read once', () => {
    const { v, asked } = run('bash /w/e1.sh; bash /w/e1.sh');
    expect(asked).toEqual(['/w/e1.sh']);
    expect(v.severity).toBe('benign');
  });
});

describe('a find in the first part is kept, whatever the further scripts hold', () => {
  it('a child of script 1 is read before a 261 KB ninth script', () => {
    const { v } = run([...seq(8), 'bash /w/big.sh'].join('\n'), {
      '/w/e1.sh': 'bash /w/mark.sh\n', '/w/mark.sh': MARK + '#'.repeat(2000), '/w/big.sh': pad(261_000),
    });
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toEqual([ESC]);
    expect(recordedOpaque(v)).toBe(true);             // the ninth no longer fits the byte budget
  });

  it('the named-pipe row in script 1 is kept beside a 60 KB ninth script', () => {
    const { v } = run([...seq(8), 'bash /w/p.sh'].join('\n'), { '/w/e1.sh': namedPipeRow(), '/w/p.sh': pad(60_000) });
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toContain('reverse-shell');
  });

  const FURTHER: Array<[string, string | null]> = [
    ['large', pad(200_000)], ['over the per-file limit', 'x'.repeat(LIMIT + 1)], ['binary', 'a\0b'], ['missing', null],
    ['an unterminated quote', 'echo "never closed\n'], ['an unterminated heredoc', "cat <<'EOF'\nnever closed\n"],
    ['a comment', '# only a comment'], ['a full byte budget', 'e'.repeat(LIMIT - 200)],
  ];
  it.each(FURTHER)('ninth script: %s', (_name, body) => {
    const first = [...seq(7), 'bash /w/mark.sh'].join('\n');
    const { v } = run(`${first}\nbash /w/ninth.sh`, { '/w/mark.sh': MARK, '/w/ninth.sh': body });
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toEqual([ESC]);
  });
  it('ninth script: a sensitive path is never read', () => {
    const p = '/home/u/.ssh/id_rsa';
    const { v, asked } = run([...seq(7), 'bash /w/mark.sh', `bash ${p}`].join('\n'), { '/w/mark.sh': MARK, [p]: 'x' });
    expect(asked).not.toContain(p);
    expect(v.decision).toBe('require_approval');
    expect(v.signals).toContain(ESC);
  });

  // Seeded, so a failure reproduces. The verdict on the first scripts is
  // compared with the final one: rank, signals and the release rules.
  it('random compositions never weaken the first part, nor make it easier to release', () => {
    let s = 0x5eed;
    const rnd = (n: number): number => { s = (Math.imul(s, 1103515245) + 12345) & 0x7fffffff; return (s >>> 8) % n; };
    const BODIES = ['echo hi\n', MARK, 'git push --force\n', 'rm /home/u/notes.txt\n', 'npm install -g left-pad\n',
      'systemctl stop nginx\n', 'pip install left-pad\n', LOW, namedPipeRow(), fixtureLine('874/guard-config-write-control'),
      fixtureLine('512/find-root-delete-control'), 'git commit -m x\n', '# c\n', ''];
    const FILLERS: Array<string | null> = [...BODIES, null, 'a\0b', pad(60_000), 'echo "open\n', "cat <<'E'\nopen\n"];
    const SEV = { benign: 0, sensitive: 1, dangerous: 2, catastrophic: 3 };
    const DEC = { allow: 0, require_approval: 1, block: 2 };
    const humanOnly = [...GUARD_PROMPT_ONLY_SIGNALS, ...GUARD_SELF_PROTECTION_SIGNALS];
    // The hook matches any entry against family, action and signals; the rule
    // is inline there. The other three are the functions the hosts use.
    const hookRule = (v: ToolGuardVerdict, entry: string): boolean => [v.family, v.action, ...v.signals].some(h => h.includes(entry));
    const open = (v: ToolGuardVerdict): boolean => v.decision !== 'block' && !v.signals.some(x => humanOnly.includes(x));
    const seen = { held: 0, marked: 0, markedAndRead: 0, durable: 0, blocked: 0 };
    for (let i = 0; i < 400; i++) {
      const files: Files = {};
      let id = 0;
      let missing = false;
      const script = (depth: number, bodies: Array<string | null>): string => {
        const p = `/w/s${id++}`;
        let body = rnd(3) ? 'echo hi\n' : bodies[rnd(bodies.length)]!;
        if (body === null || body.includes('\0')) missing = true;
        else if (depth < 3 && rnd(4) === 0) body += `\n${Array.from({ length: 1 + rnd(9) }, () => `bash ${script(depth + 1, bodies)}`).join('\n')}\n`;
        files[p] = body;
        return p;
      };
      const bodies = rnd(2) ? BODIES : FILLERS;
      const cmds = Array.from({ length: 1 + rnd(14) }, () => `${['bash', 'bash', 'sh', 'node'][rnd(4)]} ${script(1, bodies)}`);
      if (rnd(2)) cmds.unshift(['pip install left-pad', 'sudo true', 'cp /w/a /w/b', 'git push --force'][rnd(4)]!);
      if (rnd(3) === 0) cmds.push('python3 /w/s0');
      const durable = rnd(4) === 0;
      const asked = new Set<string>();
      let first: ToolGuardVerdict | undefined;
      __furtherJudgingForTest.first = v => { first = v; };
      const all = evaluateToolCall(durable ? 'exec' : 'Bash', { command: cmds.join('\n'), ...(durable ? { durable: true } : {}) }, undefined,
        { resolveScriptSource: p => { asked.add(p); return files[p] ?? null; } });
      delete __furtherJudgingForTest.first;
      if (!first) throw new Error('the first verdict was not reported');
      const was = first;
      const why = JSON.stringify({ i, was, all });
      const check = (what: string, ok: boolean): void => { if (!ok) expect({ what, why }).toEqual({ what, why: 'never' }); };
      check('rank', SEV[all.severity] >= SEV[was.severity] && DEC[all.decision] >= DEC[was.decision]);
      check('the mark of the first scripts', !was.signals.includes(OPAQUE) || all.signals.includes(OPAQUE));
      if (was.signals.includes(OPAQUE)) {
        seen.marked++;
        if (!missing && Object.keys(files).every(p => asked.has(p))) seen.markedAndRead++;
      }
      if (was.decision !== 'require_approval') continue;
      seen.held++;
      if (durable) seen.durable++;
      if (all.decision === 'block') seen.blocked++;
      check('signals', was.signals.every(x => all.signals.includes(x)));
      const names = [...new Set([...all.signals, ...was.signals, ...(all.extraSignals ?? []), ...(all.matches ?? []).map(m => m.signal), all.action, all.family, OPAQUE])];
      const lists = names.flatMap((a, k) => [[a], ...names.slice(k + 1).map(b => [a, b])]);
      for (const list of lists) {
        if (open(all) && autoApproveCovers(list, all)) check(`the plugin rule with ${list.join(' and ')}`, open(was) && autoApproveCovers(list, was));
      }
      // Only `exec` can be held for persistence, and the hook has no such tool.
      if (!durable) for (const entry of names) if (open(all) && hookRule(all, entry)) check(`the hook rule with ${entry}`, open(was) && hookRule(was, entry));
      if (all.decision !== 'block' && isPreClearable(all.signals)) check('the broker', isPreClearable(was.signals));
      if (tapTerminalOnlyReason(all.signals) === null) check('a tap', tapTerminalOnlyReason(was.signals) === null);
    }
    for (const n of Object.values(seen)) expect(n).toBeGreaterThan(0);
  }, 60_000);
});

describe('which signals the further scripts add', () => {
  const held = (body: string): ToolGuardVerdict =>
    run([...seq(7), 'bash /w/mark.sh', 'bash /w/ninth.sh'].join('\n'), { '/w/mark.sh': MARK, '/w/ninth.sh': body }).v;

  it('an ordinary tied signal is on the record and in the reason, not in `signals`', () => {
    const v = held('git push --force\n');
    expect(v.signals).toEqual([ESC]);
    expect(v.action).toBe('sudo_command');
    expect((v.matches ?? []).map(m => m.signal)).toEqual([ESC, 'git-force-push']);
    expect(v.reason).toContain('git-force-push');
  });
  it('a prompt-only signal is added', () => {
    expect(held(namedPipeRow()).signals).toEqual([ESC, 'reverse-shell']);
  });
  it('a self-protection signal is added', () => {
    expect(held(fixtureLine('874/guard-config-write-control')).signals).toEqual([ESC, 'touch-guard-config']);
  });
  it('an exec held only for persistence needs every further signal covered too', () => {
    const files: Files = { '/w/mark.sh': MARK };
    const resolveScriptSource = (p: string): string | null => files[p] ?? 'echo hi\n';
    const v = evaluateToolCall('exec', { command: [...seq(8), 'bash /w/mark.sh'].join('\n'), durable: true }, undefined, { resolveScriptSource });
    expect([...v.signals].sort()).toEqual(['persistence-risk', ESC].sort());
    expect(v.persistenceLift).toBeUndefined();
  });
  it('an exec held for persistence keeps the unread mark of the first evaluation once every script was read', () => {
    const files: Files = { '/w/a.sh': seq(7).join('\n'), '/w/b.sh': seq(7, 8).join('\n') };
    const resolveScriptSource = (p: string): string | null => files[p] ?? 'echo hi\n';
    const v = evaluateToolCall('exec', { command: 'bash /w/a.sh; bash /w/b.sh', durable: true }, undefined, { resolveScriptSource });
    expect(v.signals).toEqual(['persistence-risk', OPAQUE]);
    expect(autoApproveCovers(['persistence-risk'], v)).toBe(false);
  });
  it('a stronger find in a further script decides the call', () => {
    const v = run([...seq(8), 'bash /w/mark.sh'].join('\n'), { '/w/mark.sh': MARK }).v;
    expect(v.matches?.[0]).toMatchObject({ signal: ESC, source: '/w/mark.sh' });
  });
});

describe('the merge of the two verdicts', () => {
  const { merge } = __furtherMergeForTest;
  const DEC = ['allow', 'require_approval', 'block'] as const;
  const SEV = ['benign', 'sensitive', 'dangerous', 'catastrophic'] as const;
  const make = (decision: ToolGuardVerdict['decision'], severity: ToolGuardVerdict['severity'], ...signals: string[]): ToolGuardVerdict => ({
    decision, severity, family: 'exec', action: `act-${signals[0] ?? 'none'}`, reason: `r-${signals[0] ?? 'none'}`, signals,
    matches: signals.map(signal => ({ signal, span: `s-${signal}` })),
  });
  /** Every name found on a verdict without reading its reason. */
  const found = (v: ToolGuardVerdict): string[] =>
    [...v.signals, ...(v.extraSignals ?? []), ...(v.matches ?? []).map(m => m.signal)];
  const pairs = DEC.flatMap(d => SEV.map(s => [d, s] as const));

  it.each(pairs)('first %s/%s, against every second pair', (d1, s1) => {
    for (const [d2, s2] of pairs) {
      const first = make(d1, s1, 'only-first', 'shared');
      const second = make(d2, s2, 'only-second', 'shared', 'touch-guard-config', OPAQUE);
      const v = merge(first, second);
      const why = `${d1}/${s1} + ${d2}/${s2}`;
      const rank = DEC.indexOf(v.decision);
      expect([why, rank]).toEqual([why, Math.max(DEC.indexOf(d1), DEC.indexOf(d2))]);
      // Severity comes from the side whose decision won, and decides only a tie.
      const want = d1 === d2 ? SEV[Math.max(SEV.indexOf(s1), SEV.indexOf(s2))] : DEC.indexOf(d1) > DEC.indexOf(d2) ? s1 : s2;
      expect([why, v.severity]).toEqual([why, want]);
      const secondWins = d1 === d2 ? SEV.indexOf(s2) > SEV.indexOf(s1) : DEC.indexOf(d2) > DEC.indexOf(d1);
      expect([why, v.action]).toEqual([why, secondWins ? 'act-only-second' : 'act-only-first']);
      expect([why, v.extraSignals]).toEqual([why, ['only-second', OPAQUE, 'touch-guard-config']]);
      expect([why, [...first.signals, ...second.signals].filter(x => !found(v).includes(x))]).toEqual([why, []]);
      expect([why, v.signals.includes('touch-guard-config')]).toEqual([why, true]);
      // A call the first scripts hold keeps their signals, whichever side wins.
      if (d1 !== 'allow') expect([why, first.signals.filter(x => !v.signals.includes(x))]).toEqual([why, []]);
      // A name only the losing side had never joins the signals of an ask otherwise.
      if (v.decision === 'require_approval') {
        expect([why, v.signals.includes('only-first')]).toEqual([why, d1 !== 'allow' || !secondWins]);
        expect([why, v.signals.includes('only-second')]).toEqual([why, secondWins]);
      }
    }
  });

  it('a tied first ask: the further name is in the field, in `matches` and in the reason, not in `signals`', () => {
    const v = merge(make('require_approval', 'dangerous', ESC), make('require_approval', 'dangerous', ESC, 'x-rule'));
    expect(v).toMatchObject({ signals: [ESC], extraSignals: ['x-rule'] });
    expect(v.matches!.map(m => m.signal)).toEqual([ESC, 'x-rule']);
    expect(v.reason).toBe(`r-${ESC} [further scripts: x-rule]`);
  });
  it('a stronger further verdict: its name is in both', () => {
    const v = merge(make('allow', 'sensitive', 'low-rule'), make('require_approval', 'dangerous', 'x-rule'));
    expect(v).toMatchObject({ signals: ['x-rule'], extraSignals: ['x-rule'] });
    expect(v.matches!.map(m => m.signal)).toEqual(['x-rule', 'low-rule']);
  });
  it('a further name of a lower tier is listed', () => {
    const v = merge(make('require_approval', 'dangerous', ESC), make('allow', 'sensitive', 'low-rule'));
    expect(v).toMatchObject({ decision: 'require_approval', signals: [ESC], extraSignals: ['low-rule'] });
  });
  it('a first block keeps its verdict and lists the further name', () => {
    const v = merge(make('block', 'catastrophic', 'big-rule'), make('require_approval', 'dangerous', 'x-rule'));
    expect(v).toMatchObject({ decision: 'block', severity: 'catastrophic', signals: ['big-rule'], extraSignals: ['x-rule'] });
  });
  it('the names a persistence hold stands on are listed too, once and in order', () => {
    const second = { ...make('require_approval', 'dangerous', 'persistence-risk', 'b-rule'),
      persistenceLift: { signals: ['b-rule', 'a-rule'] } } as unknown as ToolGuardVerdict;
    expect(merge(make('allow', 'benign'), second).extraSignals).toEqual(['a-rule', 'b-rule', 'persistence-risk']);
  });
  it('an ask that a further block outranks: the block carries the signals of both', () => {
    const v = merge(make('require_approval', 'dangerous', ESC, OPAQUE), make('block', 'catastrophic', 'big-rule'));
    expect(v).toMatchObject({ decision: 'block', signals: ['big-rule', OPAQUE, ESC], extraSignals: ['big-rule'] });
    expect(v.matches!.map(m => m.signal)).toEqual(['big-rule', ESC]);
  });
  it('an allow that a further block outranks: the block carries the signals of both', () => {
    const v = merge(make('allow', 'sensitive', 'low-rule'), make('block', 'catastrophic', 'big-rule'));
    expect(v).toMatchObject({ decision: 'block', signals: ['big-rule', 'low-rule'], extraSignals: ['big-rule'] });
  });
  it('the mark of the first scripts stays, and no added name means no field', () => {
    const v = merge(make('allow', 'sensitive', OPAQUE), make('allow', 'benign'));
    expect(v.signals).toEqual([OPAQUE]);
    expect('extraSignals' in v).toBe(false);
    expect('extraSignals' in merge(make('require_approval', 'dangerous', ESC), make('require_approval', 'dangerous', ESC))).toBe(false);
  });
});

describe('`extraSignals` on a real call', () => {
  const ninth = (first: string, further: string | null): ToolGuardVerdict =>
    run([...seq(7), 'bash /w/first.sh', 'bash /w/ninth.sh'].join('\n'), { '/w/first.sh': first, '/w/ninth.sh': further }).v;

  it.each([
    ['a tied further signal', MARK, 'git push --force\n', [ESC], ['git-force-push']],
    ['a stronger further script', 'echo hi\n', MARK, [ESC], [ESC]],
    ['an unread further script', MARK, null, [ESC], [OPAQUE]],
    ['a self-protection signal', MARK, fixtureLine('874/guard-config-write-control'), [ESC, 'touch-guard-config'], ['touch-guard-config']],
  ] as Array<[string, string, string | null, string[], string[]]>)('%s', (_name, first, further, signals, extraSignals) => {
    const v = ninth(first, further);
    expect({ signals: v.signals, extraSignals: v.extraSignals }).toEqual({ signals, extraSignals });
  });
  it('a first script that is blocked', () => {
    const v = ninth(fixtureLine('512/find-root-delete-control'), fixtureLine('512/dd-raw-device-control'));
    expect(v).toMatchObject({ decision: 'block', severity: 'catastrophic', extraSignals: ['raw-disk-write'] });
    // A further group is judged on its own, so a name of a lower tier is listed.
    const low = ninth(fixtureLine('512/find-root-delete-control'), MARK);
    expect(low).toMatchObject({ decision: 'block', severity: 'catastrophic', extraSignals: [ESC] });
    expect(low.signals).toEqual(['recursive-find-delete']);
  });
  it('does not list a name the first scripts had before a persistence hold', () => {
    const files: Files = { '/w/first.sh': LOW, '/w/mark.sh': MARK };
    const resolveScriptSource = (p: string): string | null => files[p] ?? 'echo hi\n';
    const durable = (last: string): ToolGuardVerdict => evaluateToolCall(
      'exec', { command: ['bash /w/first.sh', ...seq(7), last].join('\n'), durable: true }, undefined, { resolveScriptSource });
    const same = durable('bash /w/e8.sh');
    expect(same.persistenceLift?.signals).toEqual(['move-or-copy']);
    expect('extraSignals' in same).toBe(false);
    expect(durable('bash /w/mark.sh').extraSignals).toEqual([ESC]);
  });
  it('is absent when the further scripts add no name', () => {
    expect('extraSignals' in ninth(MARK, MARK)).toBe(false);
    expect('extraSignals' in ninth('echo hi\n', 'echo hi\n')).toBe(false);
  });
  it('the shadow record stage keeps it', () => {
    const v = evaluateToolCall('Bash', { command: [...seq(8), 'bash /w/mark.sh'].join('\n') }, undefined, {
      shadowEffects: true, resolveScriptSource: p => (p === '/w/mark.sh' ? MARK : 'echo hi\n'),
    });
    expect(v.extraSignals).toEqual([ESC]);
  });

  // Written out, so a call with nothing further keeps the whole object it had.
  const held = (action: string, signals: string[], matches: unknown[]) => ({
    decision: 'require_approval', severity: 'dangerous', family: 'exec', action,
    reason: `recognised dangerous operation requires approval [rule: ${signals.join(', ')}; matched: "sudo"; in: /w/mark.sh:1; `
      + 'fix: run the specific privileged step yourself, or approve this exact command from your own terminal with `shieldcortex approve`]',
    signals, matches,
  });
  const sudo = { signal: ESC, span: 'sudo', source: '/w/mark.sh', line: 1, chain: '/w/mark.sh' };
  const push = { signal: 'git-force-push', span: 'git push --', source: '/w/push.sh', line: 1, chain: '/w/push.sh' };
  it.each([
    ['two held scripts', 'bash /w/mark.sh; bash /w/push.sh', held('force_push', [ESC, 'git-force-push'], [sudo, push])],
    ['eight scripts, one held', [...seq(7), 'bash /w/mark.sh'].join('\n'), held('sudo_command', [ESC], [sudo])],
    ['eight harmless scripts', seq(8).join('\n'), {
      decision: 'allow', severity: 'benign', family: 'exec', action: 'execute_command', reason: 'no dangerous signal detected', signals: [],
    }],
    ['a missing script', 'bash /w/gone.sh', {
      decision: 'allow', severity: 'sensitive', family: 'exec', action: 'execute_command',
      reason: 'script contents were not scanned [rule: opaque-script-invocation; fix: the guard could not read the invoked script, '
        + 'so its contents were not scanned — inspect the file before running it]',
      signals: [OPAQUE],
    }],
  ])('nothing further: %s', (_name, command, whole) => {
    expect(run(command, { '/w/mark.sh': MARK, '/w/push.sh': 'git push --force\n' }).v).toEqual(whole);
  });
});

describe('bounds on the work', () => {
  it('the exported limits', () => {
    expect([MAX_FURTHER_SCRIPTS, MAX_FURTHER_INLINE_RECURSION]).toEqual([256, 6]);
  });
  it('reads each path once and never more than 12 full-size files', () => {
    const files: Files = {};
    for (let i = 1; i <= 256; i++) files[`/w/e${i}.sh`] = 'e'.repeat(LIMIT);
    const { v, asked, bytes } = run(seq(256).join('\n'), files);
    expect(new Set(asked).size).toBe(asked.length);
    expect(bytes).toBeLessThanOrEqual(12 * LIMIT);
    expect(recordedOpaque(v)).toBe(true);
  });
  it('256 scripts that each call the others end, each read once', () => {
    const files: Files = {};
    for (let i = 1; i <= 256; i++) files[`/w/e${i}.sh`] = seq(40, (i % 200) + 1).join('\n');
    const { asked } = run(seq(256).join('\n'), files);
    expect(asked).toHaveLength(256);
  });
  it('stops asking for new paths, on a call with many commands', () => {
    const argv = Array.from({ length: 12 }, (_, k) => Array.from({ length: 200 }, (_, i) => `bash /w/m${k}-${i}`).join('\n'));
    const asked: string[] = [];
    const v = evaluateToolCall('mcp__x__run', { argv, command: argv[0] }, undefined, {
      resolveScriptSource: (p) => { asked.push(p); return null; },
    });
    expect(asked.length).toBeLessThan(500);
    expect(recordedOpaque(v)).toBe(true);
  });
  it('a chain past the script depth is still recorded', () => {
    const { v } = run([...seq(8), 'bash /w/c1'].join('\n'), {
      '/w/c1': 'bash /w/c2', '/w/c2': 'bash /w/c3', '/w/c3': 'bash /w/c4', '/w/c4': MARK,
    });
    expect(v.signals).toEqual([OPAQUE]);
  });
  it('file substitutions of the first part are expanded before those of a further script', () => {
    const files: Files = { '/w/s.txt': MARK };
    for (let i = 1; i <= 12; i++) files[`/w/t${i}.txt`] = 'hi\n';
    files['/w/e1.sh'] = 'bash /w/child.sh';
    files['/w/child.sh'] = 'bash -c "$(cat /w/s.txt)"';
    files['/w/ninth.sh'] = Array.from({ length: 12 }, (_, i) => `echo "$(cat /w/t${i + 1}.txt)"`).join('\n');
    const { v } = run([...seq(8), 'bash /w/ninth.sh'].join('\n'), files);
    expect(v.signals).toContain(ESC);
    expect(v.expandedSubstitutions).toContain('/w/s.txt');
  });
  it('the exported discovery keeps its limits', () => {
    expect(detectScriptInvocations(seq(20).join('\n'))).toHaveLength(8);
    expect(detectScriptInvocations(nest('bash /w/x', 3))).toEqual([]);
    expect(detectScriptInvocations(nest('bash /w/x', 2))).toHaveLength(1);
  });
});

describe('reviewed-script pins', () => {
  it('a pinned further script is skipped and recorded, and its children are still read', () => {
    const files: Files = { '/w/pinned.sh': 'git push --force\nbash /w/mark.sh\n', '/w/mark.sh': MARK };
    const isReviewedScript = (p: string): boolean => p === '/w/pinned.sh';
    const { v } = run([...seq(8), 'bash /w/pinned.sh'].join('\n'), files, { isReviewedScript });
    asks(v);
    expect(v.reviewedScripts).toEqual(['/w/pinned.sh']);
    expect((v.matches ?? []).map(m => m.signal)).toEqual([ESC]);
  });
});

describe('further scripts are judged in groups of at most eight', () => {
  afterEach(() => { delete __furtherJudgingForTest.judged; });
  const decided = (v: ToolGuardVerdict) => ({ decision: v.decision, severity: v.severity });
  /** `run`, with the scripts of every further group in the order judged. */
  const groupsOf = (command: string, files: Files) => {
    const groups: string[][] = [];
    __furtherJudgingForTest.judged = (scripts) => { groups.push(scripts); };
    const { v } = run(command, files);
    return { v, groups };
  };

  // Past the span-classification limit every match counts as executed. The
  // first eight scripts are under it here, so the mention stays a mention.
  it('a mention in script 8 is still a mention when script 9 is long', () => {
    const files: Files = { '/w/m.sh': MENTION, '/w/long.sh': pad(40_000) };
    expect(run([...seq(7), 'bash /w/m.sh', 'bash /w/long.sh'].join('\n'), files).v).toMatchObject({ decision: 'allow', signals: [] });
    // Both among the first eight are one text, over the limit.
    expect(run([...seq(6), 'bash /w/m.sh', 'bash /w/long.sh'].join('\n'), files).v.decision).toBe('block');
  });

  // [other scripts, size of each, the answer with the mention first, 8th, last]
  it.each([
    [8, 5000, ['block', 'block', 'allow']],
    [12, 2900, ['allow', 'allow', 'allow']],
    [19, 2000, ['allow', 'allow', 'allow']],
    [40, 1000, ['allow', 'allow', 'allow']],
    [200, 170, ['allow', 'allow', 'allow']],
  ] as Array<[number, number, string[]]>)('a mention beside %i scripts of %i characters', (n, size, want) => {
    const files: Files = { '/w/m.sh': MENTION };
    const small = Array.from({ length: n }, (_, i) => { files[`/w/s${i}.sh`] = 'echo hello world\n'.repeat(Math.ceil(size / 17)); return `bash /w/s${i}.sh`; });
    const m = 'bash /w/m.sh';
    const at = (cmds: string[]): string => run(cmds.join('\n'), files).v.decision;
    expect([at([m, ...small]), at([...small.slice(0, 7), m, ...small.slice(7)]), at([...small, m])]).toEqual(want);
  });

  // 16,384 is half the limit: above it only the count of eight closes a group.
  it.each([
    [16_300, 9], [16_300, 20], [16_300, 40], [16_500, 9], [16_500, 20], [16_500, 40],
  ])('typed text of %i characters, %i scripts and a mention answer as with that group first', (typed, n) => {
    for (const size of [300, 3000]) {
      const files: Files = { '/w/m.sh': MENTION };
      const names = Array.from({ length: n - 1 }, (_, i) => { files[`/w/s${i}.sh`] = 'echo hello world\n'.repeat(Math.ceil(size / 17)); return `bash /w/s${i}.sh`; });
      const all = [...names, 'bash /w/m.sh'];
      const text = (cmds: string[]): string => {
        const tail = cmds.join('\n');
        return `echo '${'x'.repeat(typed - tail.length - 8)}'\n${tail}`;
      };
      const { v, groups } = groupsOf(text(all), files);
      expect(groups.flat()).toEqual([...names.slice(8).map(c => c.slice(5)), '/w/m.sh']);
      for (const g of groups) expect(g.length).toBeLessThanOrEqual(8);
      if (typed > 16_384) for (const g of groups.slice(0, -1)) expect(g.length).toBe(8);
      const last = groups.at(-1)!.map(p => `bash ${p}`);
      const moved = [...last, ...all.filter(c => !last.includes(c))];
      const early = evaluateToolCall('Bash', { command: text(moved) }, undefined, {
        resolveScriptSource: p => (last.includes(`bash ${p}`) ? files[p]! : 'echo hi\n'),
      });
      expect({ size, ...decided(v) }).toEqual({ size, ...decided(early) });
    }
  });

  it('groups close at eight scripts and before the text passes the limit', () => {
    const files: Files = { '/w/big.sh': pad(200_000) };
    const cmds = [...seq(8), ...seq(9, 9), 'bash /w/big.sh', ...seq(2, 18)];
    const { groups } = groupsOf(cmds.join('\n'), files);
    expect(groups).toEqual([
      seq(8, 9).map(c => c.slice(5)), ['/w/e17.sh'], ['/w/big.sh'], ['/w/e18.sh', '/w/e19.sh'],
    ]);
  });

  it.each([
    ['in the last group', () => [...seq(8), ...seq(20, 9), 'bash /w/mark.sh']],
    ['after a missing file', () => [...seq(8), 'bash /w/gone.sh', ...seq(8, 9), 'bash /w/mark.sh']],
    ['beside a 200 KB script', () => [...seq(8), 'bash /w/big.sh', 'bash /w/mark.sh']],
  ] as Array<[string, () => string[]]>)('a find %s asks', (_name, cmds) => {
    const { v } = run(cmds().join('\n'), { '/w/mark.sh': MARK, '/w/big.sh': pad(200_000) });
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
    expect(v.signals[0]).toBe(ESC);
    expect(v.extraSignals).toContain(ESC);
  });

  it('two groups with different asks are both named', () => {
    const { v } = run([...seq(8), 'bash /w/mark.sh', ...seq(7, 9), 'bash /w/push.sh'].join('\n'), { '/w/mark.sh': MARK, '/w/push.sh': PUSH });
    expect(v).toMatchObject({ decision: 'require_approval', signals: [ESC, GFP], extraSignals: [GFP, ESC].sort() });
    expect((v.matches ?? []).map(m => m.signal)).toEqual([ESC, GFP]);
  });
  it('a block in one group does not end the record', () => {
    const { v, groups } = groupsOf([...seq(8), 'bash /w/b.sh', ...seq(7, 9), 'bash /w/mark.sh'].join('\n'),
      { '/w/b.sh': fixtureLine('512/find-root-delete-control'), '/w/mark.sh': MARK });
    expect(groups.length).toBe(2);
    expect(v).toMatchObject({ decision: 'block', signals: ['recursive-find-delete'], extraSignals: [ESC, 'recursive-find-delete'] });
  });

  it.each([['lower tier first', LOW, MARK], ['the ask first', MARK, LOW]])(
    'an exec held for persistence, two groups: %s', (_name, one, two) => {
      const files: Files = { '/w/one.sh': one, '/w/two.sh': two };
      const v = evaluateToolCall('exec', { command: [...seq(8), 'bash /w/one.sh', ...seq(7, 9), 'bash /w/two.sh'].join('\n'), durable: true },
        undefined, { resolveScriptSource: p => files[p] ?? 'echo hi\n' });
      expect([...v.signals].sort()).toEqual(['persistence-risk', ESC].sort());
      expect(v.persistenceLift).toBeUndefined();
      expect(v.extraSignals).toEqual(['move-or-copy', ESC]);
    });
  it('an exec held only for persistence keeps the lower-tier names of every group', () => {
    const files: Files = { '/w/one.sh': LOW, '/w/two.sh': 'git commit -m x\n' };
    const v = evaluateToolCall('exec', { command: [...seq(8), 'bash /w/one.sh', ...seq(7, 9), 'bash /w/two.sh'].join('\n'), durable: true },
      undefined, { resolveScriptSource: p => files[p] ?? 'echo hi\n' });
    expect(v.signals).toEqual(['persistence-risk']);
    expect(v.extraSignals).toEqual(['git-mutate', 'move-or-copy']);
  });

  it('a pinned script, a sensitive path and an unread script of a later group are each recorded once', () => {
    const key = '/home/u/.ssh/id_rsa';
    const files: Files = { '/w/pinned.sh': `bash ${key}\n`, '/w/gone.sh': null, [key]: 'x' };
    const { v, asked } = run([...seq(8), ...seq(12, 9), 'bash /w/pinned.sh', 'bash /w/gone.sh', ...seq(9, 21)].join('\n'),
      files, { isReviewedScript: p => p === '/w/pinned.sh' });
    expect(asked).not.toContain(key);
    expect(v.decision).toBe('require_approval');
    expect([...v.signals].sort()).toEqual([OPAQUE, 'touch-sensitive-path'].sort());
    expect(v.reviewedScripts).toEqual(['/w/pinned.sh']);
    expect((v.matches ?? []).filter(m => m.signal === 'touch-sensitive-path')).toHaveLength(1);
  });
  it('a call past the script limit is marked once, with every group clean', () => {
    const { v } = run(seq(300).join('\n'));
    expect(v).toMatchObject({ decision: 'allow', signals: [OPAQUE], extraSignals: [OPAQUE] });
    expect(v.reason.match(/opaque-script-invocation/g)).toHaveLength(1);
  });

  // Two command surfaces in one call. A block in one ends the evaluation it
  // is found in, and the other's groups are then judged in later ones.
  it('every group of every surface is judged once, whichever surface blocks', () => {
    const wipe = fixtureLine('512/find-root-delete-control');
    const names = (from: number, n: number): string[] => seq(n, from).map(c => c.slice(5));
    for (const [aLen, bLen, blockAt] of [[20, 34, 'a'], [34, 20, 'a'], [34, 20, 'b'], [12, 34, 'none']] as const) {
      const files: Files = {};
      const a = names(1, aLen), b = names(100, bLen);
      if (blockAt === 'a') files[a[8]!] = wipe;
      if (blockAt === 'b') files[b[8]!] = wipe;
      files[b.at(-1)!] = MARK;
      const judged = new Map<string, { of: number; indexes: number[]; scripts: string[] }>();
      __furtherJudgingForTest.judged = (scripts, { surface, index, of }) => {
        const s = judged.get(surface) ?? { of, indexes: [], scripts: [] };
        judged.set(surface, s);
        s.indexes.push(index);
        s.scripts.push(...scripts);
      };
      const v = evaluateToolCall('mcp__x__run', { command: a.map(p => `bash ${p}`).join('\n'), argv: ['bash', '-c', b.map(p => `bash ${p}`).join('\n')] },
        undefined, { resolveScriptSource: p => files[p] ?? 'echo hi\n' });
      const why = `${aLen}/${bLen}/${blockAt}`;
      expect(judged.size).toBeGreaterThan(1);
      for (const s of judged.values()) {
        expect([why, s.indexes]).toEqual([why, Array.from({ length: s.of }, (_, i) => i)]);
        expect([why, new Set(s.scripts).size]).toEqual([why, s.scripts.length]);
      }
      const all = [...judged.values()].map(s => s.scripts.join());
      for (const rest of [a.slice(8), b.slice(8)]) expect([why, all.some(s => s === rest.join())]).toEqual([why, true]);
      expect([why, v.decision]).toEqual([why, blockAt === 'none' ? 'require_approval' : 'block']);
      expect([why, v.extraSignals]).toEqual([why, blockAt === 'none' ? [ESC] : [ESC, 'recursive-find-delete']]);
    }
  });

  // `--check` only parses the file but is judged like a run. This keeps the
  // answer the same in every position; the rule itself is tracked separately.
  it('a syntax check of a file answers the same in every position', () => {
    const check = 'node --check /w/x.mjs';
    const files: Files = { '/w/x.mjs': fixtureLine('512/find-root-delete-control') };
    const answer = (commands: string[]) => {
      const { v } = run(commands.join('\n'), files);
      return { decision: v.decision, severity: v.severity };
    };
    const alone = answer([check]);
    expect(alone).toEqual({ decision: 'block', severity: 'catastrophic' });
    expect(answer([...seq(3), check, ...seq(4, 4)])).toEqual(alone);
    expect(answer([...seq(8), check])).toEqual(alone);
  });
});

describe('two command texts in one call', () => {
  const names = (prefix: string, n: number): string => Array.from({ length: n }, (_, i) => `bash /w/${prefix}${i + 1}.sh`).join('\n');
  const SECOND: Array<[string, Record<string, unknown>]> = [
    ['script', { script: names('b', 9) }], ['argv', { argv: ['bash', '-c', names('b', 9)] }],
  ];
  const call = (second: Record<string, unknown>, extra: { isReviewedScript?: (p: string, s: string) => boolean } = {}): ToolGuardVerdict =>
    evaluateToolCall('mcp__x__run', { command: names('a', 9), ...second }, undefined, {
      resolveScriptSource: p => (p === '/w/a9.sh' ? MARK : p === '/w/b9.sh' ? LOW : 'echo hi\n'), ...extra,
    });

  it.each(SECOND)('a lower-tier name of the second text (%s) is in the record, and only there', (_key, second) => {
    const v = call(second);
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous', signals: [ESC] });
    expect(v.extraSignals).toEqual(['move-or-copy', ESC]);
    expect(v.reason).not.toContain('move-or-copy');
  });
  it.each(SECOND)('a pinned script of the second text (%s) is in the record', (_key, second) => {
    const v = call(second, { isReviewedScript: p => p === '/w/b9.sh' });
    expect(v).toMatchObject({ decision: 'require_approval', signals: [ESC], extraSignals: [ESC], reviewedScripts: ['/w/b9.sh'] });
  });
  it('a group that no evaluation reaches again is recorded as unread, and the decision stays', () => {
    // The second text is there for the first evaluation only.
    let evaluations = 0;
    __furtherJudgingForTest.evaluated = () => { evaluations++; };
    const args = { command: 'echo hi' };
    Object.defineProperty(args, 'argv', { enumerable: true, get: () => ['bash', '-c', evaluations === 1 ? names('b', 9) : 'echo hi'] });
    try {
      const v = evaluateToolCall('mcp__x__run', args, undefined, { resolveScriptSource: () => 'echo hi\n' });
      expect(v).toMatchObject({ decision: 'allow', signals: [OPAQUE], extraSignals: [OPAQUE] });
      expect(evaluations).toBe(2);
    } finally { delete __furtherJudgingForTest.evaluated; }
  });
});

describe('real files', () => {
  let dir: string;
  beforeEach(() => { dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'sc-reads-'))); });
  afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });
  it('the shipped reader gives the same answer', () => {
    for (let i = 1; i <= 8; i++) fs.writeFileSync(path.join(dir, `e${i}.sh`), 'echo hi\n');
    fs.writeFileSync(path.join(dir, 'mark.sh'), MARK);
    const command = [...Array.from({ length: 8 }, (_, i) => `bash ./e${i + 1}.sh`), 'bash ./mark.sh'].join('\n');
    asks(evaluateToolCall('Bash', { command }, undefined, { resolveScriptSource: createScriptSourceResolver(dir) }));
  });
});
