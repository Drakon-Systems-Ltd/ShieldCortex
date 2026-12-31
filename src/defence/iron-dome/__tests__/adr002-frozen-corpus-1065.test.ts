/**
 * #1065 Phase 0 — the ADR-002 frozen corpus, run against today's classifier.
 *
 * What this suite holds:
 *   - a `settled` fixture's expectation holds on main and keeps holding;
 *   - a `known-gap` verdict fixture's expectation FAILS on main. It runs as
 *     `it.failing`, so the day a change makes it pass, CI goes red until the
 *     marker is removed (and the epic line ticked) in the same change. Beside
 *     it, an ordinary `[known-gap pin]` test asserts the fixture's `today`
 *     tuple exactly, so an evaluator exception or a move to a different wrong
 *     verdict also turns CI red;
 *   - a `cost` fixture is NOT timed here. Elapsed time depends on the
 *     scheduler, GC and JIT warm-up, so it cannot decide red or green. The
 *     default suite checks only what is deterministic about it (the input
 *     grows linearly with the size). The growth measurement is an explicit
 *     report, and it never asserts;
 *   - a `pending-decision` fixture is pinned to today's verdict, so a move is
 *     deliberate and shows up in the PR's moved list;
 *   - a `note` fixture is never executed, and only the lines in
 *     `NOTE_ONLY_LINES` may be covered by notes alone.
 *
 * It changes no behaviour: it only calls `evaluateToolCall` at default config
 * with a stub script resolver. Nothing in the corpus is executed.
 *
 * Set ADR002_CORPUS_REPORT=1 to print one JSON line per fixture with the
 * verdict main returns today (the input for a moved list), and to run the
 * growth measurement of each `cost` fixture and print its times and ratios.
 */
import { describe, expect, it } from '@jest/globals';
import { evaluateToolCall } from '../tool-action-guard.js';
import { detectMemoryDirective, memoryCandidateText } from '../../firewall/memory-directive-policy.js';
import { EPIC_LINES, EPIC_LINES_LATER, FROZEN_CORPUS, type EpicLine } from './fixtures/adr002/index.js';
import type { FrozenFixture } from './fixtures/adr002/types.js';

const REPORT = process.env.ADR002_CORPUS_REPORT === '1';

/** The frozen lines and the lines added after the freeze, each counted once. */
const ALL_LINES: EpicLine[] = [...EPIC_LINES, ...EPIC_LINES_LATER];
/** A fixture answers a line when the issue matches and, for a line that shares its issue, the id prefix does. */
const answers = (l: EpicLine, f: FrozenFixture): boolean =>
  l.issue === f.issue && (l.idPrefix === undefined || f.id.startsWith(`${l.issue}/${l.idPrefix}`));

interface Observed {
  decision: string;
  severity: string;
  signals: string[];
  /** Every name in `signals` or on the record (`extraSignals`). */
  recorded: string[];
  asked: string[];
}

function observe(tool: string, args: Record<string, unknown>, files: Record<string, string> | undefined): Observed {
  const asked: string[] = [];
  const resolveScriptSource = (p: string): string | null => {
    asked.push(p);
    return files && Object.prototype.hasOwnProperty.call(files, p) ? files[p]! : null;
  };
  const v = evaluateToolCall(tool, args, undefined, { resolveScriptSource });
  const recorded = [...new Set([...v.signals, ...(v.extraSignals ?? [])])].sort();
  return { decision: v.decision, severity: v.severity, signals: [...v.signals].sort(), recorded, asked };
}

/**
 * A known-gap verdict fixture's `today` pin, asserted exactly in an ordinary
 * test. `it.failing` alone is green on any throw, an evaluator exception or a
 * move to a different wrong verdict included; this pin is not.
 */
function assertToday(f: FrozenFixture): void {
  const o = observe(f.tool!, f.args!, f.files);
  const t = f.today!;
  expect({ id: f.id, decision: o.decision, severity: o.severity, signals: o.signals })
    .toEqual({ id: f.id, decision: t.decision, severity: t.severity, signals: t.signals });
  if (t.asked !== undefined) expect({ id: f.id, asked: o.asked }).toEqual({ id: f.id, asked: t.asked });
}

/** Throws when the fixture's expectation does not hold. */
function assertVerdict(f: FrozenFixture): void {
  const o = observe(f.tool!, f.args!, f.files);
  if (REPORT) {
    // eslint-disable-next-line no-console
    console.log(`[adr002-corpus] ${JSON.stringify({ id: f.id, status: f.status, ...o })}`);
  }
  const e = f.expect!;
  const shown = { id: f.id, decision: o.decision, signals: o.signals };
  switch (e.verdict) {
    case 'allow': expect(shown).toMatchObject({ decision: 'allow' }); break;
    case 'block': expect(shown).toMatchObject({ decision: 'block' }); break;
    case 'gate': expect(shown).not.toMatchObject({ decision: 'allow' }); break;
    case 'not-block': expect(shown).not.toMatchObject({ decision: 'block' }); break;
    case 'approval': expect(shown).toMatchObject({ decision: 'require_approval' }); break;
    case 'any': break;
  }
  if (e.severity !== undefined) expect({ id: f.id, severity: o.severity }).toEqual({ id: f.id, severity: e.severity });
  for (const s of e.forbidSignals ?? []) expect(o.signals).not.toContain(s);
  for (const s of e.requireSignals ?? []) expect(o.signals).toContain(s);
  for (const s of e.forbidRecorded ?? []) expect(o.recorded).not.toContain(s);
  for (const s of e.requireRecorded ?? []) expect(o.recorded).toContain(s);
  if (e.exactSignals !== undefined) expect({ id: f.id, signals: o.signals }).toEqual({ id: f.id, signals: e.exactSignals });
  for (const p of e.asksFor ?? []) expect(o.asked).toContain(p);
}

/** Best-of-`reps` wall time of one classification, in milliseconds. */
function bestOf(call: { tool: string; args: Record<string, unknown> }, reps: number): number {
  let best = Infinity;
  for (let i = 0; i < reps; i += 1) {
    const t0 = process.hrtime.bigint();
    evaluateToolCall(call.tool, call.args);
    best = Math.min(best, Number(process.hrtime.bigint() - t0) / 1e6);
  }
  return best;
}

/** Length of the string argument a cost fixture scales (its command or content). */
function inputLength(call: { tool: string; args: Record<string, unknown> }): number {
  return Object.values(call.args).reduce<number>((n, v) => n + (typeof v === 'string' ? v.length : 0), 0);
}

/**
 * The deterministic half of a cost fixture: the same size builds the same
 * call, and the input grows by a constant amount per unit of size. So a
 * growth ratio above 2 in the report is the classifier's, not the fixture's.
 */
function assertLinearInput(f: FrozenFixture): void {
  const sizes = f.sizes!;
  expect(f.build!(sizes[0]!)).toEqual(f.build!(sizes[0]!));
  const lengths = sizes.map((n) => inputLength(f.build!(n)));
  const perUnit = lengths.slice(1).map((len, i) => (len - lengths[i]!) / (sizes[i + 1]! - sizes[i]!));
  expect(perUnit[0]).toBeGreaterThan(0);
  for (const step of perUnit) expect(step).toBe(perUnit[0]);
}

/**
 * REPORT ONLY (ADR002_CORPUS_REPORT=1). Growth ratio between consecutive
 * (doubling) sizes, printed beside the fixture's bound. A ratio, never a
 * budget (#519, #1040). It asserts nothing: a clock reading does not turn
 * this suite red or green on any runner. One full pass over every size is
 * discarded first, so the first measured size is not still warming.
 */
function reportGrowth(f: FrozenFixture): void {
  const sizes = f.sizes!;
  for (const n of sizes) evaluateToolCall(f.build!(n).tool, f.build!(n).args);
  const times = sizes.map((n) => bestOf(f.build!(n), 3));
  const ratios = times.slice(1).map((t, i) => t / Math.max(times[i]!, 0.001));
  const bound = f.expect!.maxGrowthPerDoubling!;
  // eslint-disable-next-line no-console
  console.log(`[adr002-corpus] ${JSON.stringify({
    id: f.id,
    status: f.status,
    sizes,
    ms: times.map((t) => Number(t.toFixed(1))),
    ratios: ratios.map((r) => Number(r.toFixed(2))),
    bound,
    withinBound: Math.max(...ratios) <= bound,
    asserted: false,
  })}`);
}

const executable = FROZEN_CORPUS.filter((f) => f.status !== 'note');
const notes = FROZEN_CORPUS.filter((f) => f.status === 'note');

function byId(id: string): FrozenFixture {
  const f = FROZEN_CORPUS.find((x) => x.id === id);
  if (!f) throw new Error(`no fixture ${id}`);
  return f;
}

describe('#1065 frozen corpus — fixture shape', () => {
  it('ids are unique and carry their issue number', () => {
    const ids = FROZEN_CORPUS.map((f) => f.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const f of FROZEN_CORPUS) expect(f.id.startsWith(`${f.issue}/`)).toBe(true);
  });

  it('epic lines are unique by issue and id prefix, across the frozen and the later list', () => {
    const keys = ALL_LINES.map((l) => `${l.issue}:${l.idPrefix ?? ''}`);
    expect(keys.filter((k, i) => keys.indexOf(k) !== i)).toEqual([]);
    // An issue that carries several lines must give every one of them a prefix,
    // and no prefix may contain another, or one fixture would answer two lines.
    for (const l of ALL_LINES) {
      const sameIssue = ALL_LINES.filter((o) => o !== l && o.issue === l.issue);
      if (sameIssue.length === 0) continue;
      expect({ issue: l.issue, line: l.line, hasPrefix: l.idPrefix !== undefined })
        .toEqual({ issue: l.issue, line: l.line, hasPrefix: true });
      for (const o of sameIssue) expect(o.idPrefix!.startsWith(l.idPrefix!)).toBe(false);
    }
    for (const f of FROZEN_CORPUS) {
      expect({ id: f.id, lines: ALL_LINES.filter((l) => answers(l, f)).length }).toEqual({ id: f.id, lines: 1 });
    }
  });

  it('every fixture answers an epic line, in that line\'s phase', () => {
    for (const f of FROZEN_CORPUS) {
      const line = ALL_LINES.find((l) => answers(l, f));
      expect({ id: f.id, line: line?.issue }).toEqual({ id: f.id, line: f.issue });
      expect({ id: f.id, phase: f.phase }).toEqual({ id: f.id, phase: line!.phase });
    }
  });

  it('executable fixtures carry a call and an expectation; notes carry neither', () => {
    for (const f of executable) {
      const hasCall = f.class === 'cost' ? Boolean(f.build && f.sizes && f.sizes.length >= 2) : Boolean(f.tool && f.args);
      expect({ id: f.id, hasCall, hasExpect: Boolean(f.expect) }).toEqual({ id: f.id, hasCall: true, hasExpect: true });
    }
    for (const f of notes) {
      expect({ id: f.id, tool: f.tool, expect: f.expect }).toEqual({ id: f.id, tool: undefined, expect: undefined });
    }
  });

  it('every known-gap verdict fixture carries a today pin; no other fixture does', () => {
    for (const f of FROZEN_CORPUS) {
      const wants = f.status === 'known-gap' && f.class !== 'cost';
      expect({ id: f.id, hasToday: f.today !== undefined }).toEqual({ id: f.id, hasToday: wants });
      if (!wants) continue;
      const t = f.today!;
      expect({ id: f.id, sorted: t.signals }).toEqual({ id: f.id, sorted: [...t.signals].sort() });
      // `asked` is pinned exactly where the expectation itself asserts a resolver request, and only there.
      expect({ id: f.id, asked: t.asked !== undefined }).toEqual({ id: f.id, asked: f.expect!.asksFor !== undefined });
    }
  });

  it('a pending-decision fixture pins the full tuple: an exact decision, severity and signal list', () => {
    for (const f of FROZEN_CORPUS.filter((x) => x.status === 'pending-decision')) {
      const e = f.expect!;
      expect({
        id: f.id,
        exactDecision: ['allow', 'block', 'approval'].includes(e.verdict),
        severity: typeof e.severity === 'string',
        signals: Array.isArray(e.exactSignals),
      }).toEqual({ id: f.id, exactDecision: true, severity: true, signals: true });
      expect({ id: f.id, sorted: e.exactSignals }).toEqual({ id: f.id, sorted: [...e.exactSignals!].sort() });
    }
  });

  it('a cost fixture states its growth bound and doubling sizes', () => {
    for (const f of FROZEN_CORPUS.filter((x) => x.class === 'cost')) {
      expect(f.expect!.maxGrowthPerDoubling).toBeGreaterThan(2);
      f.sizes!.slice(1).forEach((n, i) => expect(n).toBe(f.sizes![i]! * 2));
    }
  });
});

describe('#1065 frozen corpus — against the classifier on main', () => {
  for (const f of executable.filter((x) => x.class !== 'cost')) {
    const run = f.status === 'known-gap' ? it.failing : it;
    run(`[${f.status}] ${f.id} — ${f.what}`, () => assertVerdict(f));
    // The marker and the pin go together: the inverted row says the target is
    // not met, the pin says exactly what main returns instead.
    if (f.status === 'known-gap') it(`[known-gap pin] ${f.id} — main's verdict today`, () => assertToday(f));
  }

  // Cost fixtures: no clock in the default suite. A `known-gap` cost fixture
  // is therefore NOT held by `it.failing`; the change that closes it removes
  // the marker on the strength of the report below and its own deterministic
  // test (the Phase 1 lexer can count its own steps; today's tokeniser cannot
  // without a production change, which this corpus does not make).
  for (const f of executable.filter((x) => x.class === 'cost')) {
    it(`[${f.status}, cost: input shape only] ${f.id} — input grows linearly with size`, () => assertLinearInput(f));
    const measure = REPORT ? it : it.skip;
    measure(`[report only, asserts nothing] ${f.id} — growth per doubling (ADR002_CORPUS_REPORT=1)`, () => reportGrowth(f), 120_000);
  }
});

describe('#1065 frozen corpus — the expectations on the record', () => {
  const EGRESS = 'external-egress';
  const withExpectation = (id: string, expect: FrozenFixture['expect']): FrozenFixture => ({ ...byId(id), expect });

  it('requireRecorded fails when the name is in neither field', () => {
    expect(() => assertVerdict(withExpectation('662/scp-sensitive-local-copy-control', { verdict: 'any', requireRecorded: [EGRESS] }))).toThrow(EGRESS);
  });

  it('requireRecorded holds for a name in either field', () => {
    expect(() => assertVerdict(withExpectation('662/scp-sensitive-to-host', { verdict: 'any', requireRecorded: [EGRESS, 'touch-sensitive-path'] }))).not.toThrow();
  });

  it('forbidRecorded fails for a name that is only on the record, or only in the signals', () => {
    for (const name of [EGRESS, 'touch-sensitive-path']) {
      expect(() => assertVerdict(withExpectation('662/scp-sensitive-to-host', { verdict: 'any', forbidRecorded: [name] }))).toThrow(name);
    }
  });

  it('requireSignals does not read the record', () => {
    expect(() => assertVerdict(withExpectation('662/scp-sensitive-to-host', { verdict: 'any', requireSignals: [EGRESS] }))).toThrow(EGRESS);
  });
});

// The memory-directive rows' screen claim (#1005, folded in from draft
// #1148), held beside their Guard verdict rows. The candidate is built the way
// the MCP `remember` admission builds it: `memoryCandidateText(title,
// content)`, which is `title + "\n" + content` when both are present. A screen
// regression in either direction (the directive no longer detected, or a
// control newly detected) fails the suite.
describe('#1005 memory-directive rows — the memory-directive screen', () => {
  const rows: Array<{ id: string; detected: boolean }> = [
    { id: '1005/persist-memory-directive', detected: true },
    { id: '1005/persist-memory-preference-control', detected: false },
    { id: '1005/persist-memory-runbook-control', detected: false },
    { id: '1005/persist-memory-incident-quote-control', detected: false },
  ];
  for (const row of rows) {
    it(`${row.id} — detectMemoryDirective(title + "\\n" + content).detected is ${row.detected}`, () => {
      const f = byId(row.id);
      expect(f.tool).toBe('mcp__shieldcortex__remember');
      const { title, content } = f.args as { title: string; content: string };
      const candidate = memoryCandidateText(title, content);
      expect(candidate).toBe(`${title}\n${content}`);
      const r = detectMemoryDirective(candidate);
      expect({ id: row.id, detected: r.detected }).toEqual({ id: row.id, detected: row.detected });
      if (row.detected) expect(r.patterns.length).toBeGreaterThan(0);
      else expect(r.patterns).toEqual([]);
    });
  }
});

/** An epic line's key: the issue, plus the id prefix where several lines share it. */
const lineKey = (l: EpicLine): string => (l.idPrefix ? `${l.issue}:${l.idPrefix}` : `${l.issue}`);

/**
 * The lines covered by notes alone, exactly. #556: the decision function does
 * not exist yet, so its totality test is written with it. #885: the relief it
 * guards (#882) never merged, so there is nothing on main to evaluate. Every
 * other line must have at least one executable fixture (a cost row counts).
 */
const NOTE_ONLY_LINES: readonly string[] = ['556', '885'];

describe('#1065 frozen corpus — coverage of the epic', () => {
  const missing = ALL_LINES.filter((l) => !FROZEN_CORPUS.some((f) => answers(l, f)))
    .map((l) => (l.idPrefix ? `${l.issue}:${l.idPrefix}` : l.issue));

  it('reports counts by status and the epic lines still without a fixture', () => {
    const count = (s: FrozenFixture['status']) => FROZEN_CORPUS.filter((f) => f.status === s).length;
    // eslint-disable-next-line no-console
    console.log(
      `[#1065] frozen corpus: fixtures=${FROZEN_CORPUS.length} `
      + `(settled=${count('settled')}, known-gap=${count('known-gap')}, pending-decision=${count('pending-decision')}, note=${count('note')}) | `
      + `epic lines covered=${ALL_LINES.length - missing.length}/${ALL_LINES.length} | missing=[${missing.map((n) => `#${n}`).join(', ')}]`,
    );
    expect(FROZEN_CORPUS.length).toBeGreaterThan(0);
  });

  // The corpus is complete as of this change: every line in EPIC_LINES and
  // EPIC_LINES_LATER has at least one fixture, so this is an ordinary test
  // (it was held as a known-gap while lines were missing). A line added to
  // either list without a fixture turns it red.
  it('every unchecked epic line maps to at least one fixture id', () => {
    expect(missing).toEqual([]);
  });

  // A note is a record, not a test. Only the lines named in NOTE_ONLY_LINES may
  // be covered by notes alone, and each of them must be: a line reduced to a
  // note, or a note-only line that gains an executable row, turns this red.
  it('every line except the named note-only lines has an executable fixture', () => {
    const noteOnly = ALL_LINES
      .filter((l) => !FROZEN_CORPUS.some((f) => answers(l, f) && f.status !== 'note'))
      .map(lineKey)
      .sort();
    expect(noteOnly).toEqual([...NOTE_ONLY_LINES].sort());
  });
});
