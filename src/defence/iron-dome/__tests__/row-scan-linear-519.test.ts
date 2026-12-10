/**
 * #519 (epic #1065, Phase 1): the linear row scan for the two package-install
 * rows, DANGEROUS `install-package-global` and SENSITIVE
 * `local-package-install`.
 *
 * The cost #519 measured was never the tokeniser: it was these two regex rows,
 * retried by the regex engine from every package-manager word. The guard now
 * computes where each row first matches and runs the row's own regex sticky
 * there (see `RowScan` in tool-action-guard.ts). This suite holds:
 *
 *   1. attachment: both scans are attached, each to a row with identical
 *      source and flags, and every hand-copied piece of a spec (leading word,
 *      separator class, each tail, the install verb) is a verbatim piece of
 *      its row, so an edit that misses one fails here;
 *   2. differential: the scan returns exactly what the plain regex returns
 *      (index, matched text, groups) for a search from 0, from many other
 *      starts, and over a whole global iteration. Inputs: named edge cases,
 *      every string literal of the guard test files that name a package
 *      manager plus the guard precision and frozen corpora, SEEDED random
 *      strings biased to the rows' vocabulary (each row must both hit and
 *      miss often), an exhaustive enumeration of short token strings at every
 *      start, and interleaved live scans of both rows. The fallback never runs.
 *      Resumed searches inside matchSpansClassified are pinned at verdict level;
 *   3. linearity, with no clock: with the test meter on, every list build,
 *      cursor move, candidate and sticky run is charged what it reads. At n and
 *      2n the charge grows by at most 2.2, and it never exceeds a fixed
 *      multiple of the input length, including a dense no-match input with
 *      many leading words and many tails in different separator segments.
 *      The meter counts the scan's own work. It cannot count the regex
 *      engine's backtracking, so the "before" side of #519 is the wall-clock
 *      report in the frozen corpus (ADR002_CORPUS_REPORT=1), not this test.
 *
 * Nothing here is executed as a command: inputs are classifier data only.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateToolCall, __rowScanForTest } from '../tool-action-guard.js';
import { GUARD_PRECISION_CORPUS } from '../guard-precision-corpus.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';

const SEED = 519;
const RANDOM_CASES = 25_000;
const RANDOM_FROMS = 8;

const here = dirname(fileURLToPath(import.meta.url));
// This suite covers the two package-manager rows; the other RowScan rows and
// the row finders have their own suite (row-finder-linear.test.ts).
const isPackageRow = (row: RegExp): boolean => /^\\b\(\?:npm\|yarn\|pnpm\|bun\)\\b/.test(row.source);
const ROWS = __rowScanForTest.rows().filter(isPackageRow);
const SPECS = __rowScanForTest.specs().filter((spec) => isPackageRow(spec.row));
/** The table row (as attached) for a spec, by exact source and flags. */
const rowOf = (spec: { row: RegExp }): RegExp =>
  ROWS.find((r) => r.source === spec.row.source && r.flags === spec.row.flags)!;
const GLOBAL_ROW = rowOf(SPECS[0]!);
const LOCAL_ROW = rowOf(SPECS[1]!);

/** A match as a plain value: index, every group, named groups. */
function shape(m: RegExpExecArray | RegExpMatchArray | null): unknown {
  return m === null ? null : { index: m.index, all: [...m], groups: m.groups };
}

function plainFrom(row: RegExp, text: string, from: number): RegExpExecArray | null {
  const g = new RegExp(row.source, row.flags + 'g');
  g.lastIndex = from;
  return g.exec(text);
}

/** mulberry32: small, seeded, reproducible. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const VOCAB = [
  // package-manager words, cased and glued variants
  'npm', 'NPM', 'Npm', 'yarn', 'pnpm', 'bun', 'BUN', 'xnpm', 'npmx', 'npm_', 'pnpmx', 'npx',
  // install words and near misses
  'install', 'INSTALL', 'i', 'I', 'in', 'ins', 'inst', 'insta', 'instal', 'installs', 'isnt', 'isntall',
  'add', 'ADD', 'ci', 'CI', 'adds', 'ls', 'view', 'run',
  // flags
  '-g', '-G', "'-g'", '"-g"', "'-g", '-g"', '-gx', '--global', '--GLOBAL', '--global-style', '--global=false',
  '--location=global', '--location=globalx', 'global', 'global add', 'global  add', 'global\tadd', 'globaladd',
  '-', '--', '-x', 'pkg', 'other-helper', 'x=1', 'sudo', 'echo', '#',
  // separators
  '|', '||', ';', '&', '&&', '\n', '\r\n', '\n\n',
  // whitespace that \s matches
  ' ', '  ', '\t', ' ', ' ', ' ', '　', ' ', '﻿', '\v', '\f',
  // quotes, substitutions, escapes, unicode, lone surrogates
  "'", '"', '`', '$(', ')', '\\', '$VAR', '${X}', '<<EOF', 'EOF', 'é', 'ſ', 'K', 'ı', '\u{1F600}',
  '\ud800', '\udfff', 'a\ud83d', '\ude00b',
];

function randomCommand(next: () => number): string {
  const n = 1 + Math.floor(next() * 28);
  let s = '';
  for (let i = 0; i < n; i++) {
    const glue = next() < 0.75 ? ' ' : '';
    s += glue + VOCAB[Math.floor(next() * VOCAB.length)]!;
  }
  return s;
}

/** Every plain string literal of the guard test files that name a package manager. */
function harvestedLiterals(): string[] {
  const out: string[] = [];
  const lit = /'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\$]|\\.|\$(?!\{))*)`/g;
  for (const dir of [here, join(here, '..', '..', '__tests__'), join(here, '..', '..', '..', '__tests__')]) {
    let files: string[];
    try { files = readdirSync(dir).filter((f) => f.endsWith('.test.ts')); } catch { continue; }
    for (const f of files) {
      const src = readFileSync(join(dir, f), 'utf8');
      if (!/\b(?:npm|yarn|pnpm|bun)\b/i.test(src)) continue;
      for (const m of src.matchAll(lit)) {
        const body = m[1] ?? m[2] ?? m[3] ?? '';
        if (body.length > 0) out.push(body.replace(/\\n/g, '\n').replace(/\\t/g, '\t'));
      }
    }
  }
  return out;
}

function corpusStrings(): string[] {
  const out: string[] = [];
  const collect = (v: unknown): void => {
    if (typeof v === 'string') out.push(v);
    else if (Array.isArray(v)) v.forEach(collect);
    else if (v && typeof v === 'object') Object.values(v).forEach(collect);
  };
  for (const e of GUARD_PRECISION_CORPUS) collect(e.args);
  for (const f of FROZEN_CORPUS) {
    collect(f.args);
    collect(f.files);
    if (f.build && f.sizes) collect(f.build(f.sizes[0]!).args);
  }
  return out;
}

/**
 * Throws on the first input where the scan and the plain regex disagree, for
 * a search from each of `froms` and for a whole global iteration. Compared as
 * JSON; `expect` runs only on a mismatch, so it prints the full case.
 */
function assertSame(row: RegExp, text: string, froms: number[]): void {
  const scan = {
    at: froms.map((from) => shape(__rowScanForTest.exec(row, text, from))),
    all: __rowScanForTest.matchAll(row, text).map(shape),
  };
  const plain = {
    at: froms.map((from) => shape(from === 0 ? new RegExp(row.source, row.flags).exec(text) : plainFrom(row, text, from))),
    all: [...text.matchAll(new RegExp(row.source, row.flags + 'g'))].map(shape),
  };
  if (JSON.stringify(scan) !== JSON.stringify(plain)) {
    expect({ row: row.source, text, froms, ...scan }).toEqual({ row: row.source, text, froms, ...plain });
  }
}

function randomFroms(text: string, next: () => number): number[] {
  const froms = [0];
  for (let k = 0; k < RANDOM_FROMS; k++) froms.push(Math.floor(next() * (text.length + 1)));
  return froms;
}

/** The body of a zero-width lookahead source `(?=…)`. */
const lookaheadBody = (src: string): string => {
  expect(src.startsWith('(?=') && src.endsWith(')')).toBe(true);
  return src.slice(3, -1);
};

describe('#519 row scan: attachment', () => {
  it('both scans are attached, each to exactly one table row with identical source and flags', () => {
    expect(SPECS).toHaveLength(2);
    expect(ROWS).toHaveLength(2);
    for (const spec of SPECS) {
      const same = ROWS.filter((r) => r.source === spec.row.source && r.flags === spec.row.flags);
      expect({ spec: spec.row.source, attached: same.length }).toEqual({ spec: spec.row.source, attached: 1 });
    }
    expect(GLOBAL_ROW.source).toContain('global');
    expect(LOCAL_ROW.source).not.toContain('global');
  });

  it('every hand-copied piece of a spec is a verbatim piece of its row', () => {
    for (const spec of SPECS) {
      const row = spec.row.source;
      const pieces: Array<[string, string]> = [];
      // Leading word: `(?=(` + word + `))`.
      expect(spec.lead.source.startsWith('(?=(') && spec.lead.source.endsWith('))')).toBe(true);
      pieces.push(['lead', spec.lead.source.slice(4, -2)]);
      spec.tails.forEach((t, i) => pieces.push([`tail ${i}`, lookaheadBody(t.source)]));
      if (spec.verb) pieces.push(['verb', spec.verb.source]);
      for (const [name, piece] of pieces) {
        expect({ name, piece, inRow: row.includes(piece) }).toEqual({ name, piece, inRow: true });
      }
      // The separator class is exactly the row's negated span class, and the
      // row has no other negated span class.
      expect(spec.sep.source.startsWith('[') && spec.sep.source.endsWith(']')).toBe(true);
      const spans = [...row.matchAll(/\[\^([^\]]*)\]\*/g)].map((m) => `[${m[1]}]`);
      expect(spans.length).toBeGreaterThan(0);
      for (const s of spans) expect({ span: s }).toEqual({ span: spec.sep.source });
      // Case folding is the row's: every lettered piece carries the same `i`.
      for (const re of [spec.lead, ...spec.tails, ...(spec.verb ? [spec.verb] : [])]) {
        expect({ piece: re.source, i: re.flags.includes('i') }).toEqual({ piece: re.source, i: spec.row.flags.includes('i') });
      }
    }
  });
});

describe('#519 row scan: differential against the plain regex', () => {
  // Named edge cases. `expect` is the plain regex's own first match text,
  // pinned so a reader can see which alternative and which span each one is.
  const named: Array<[string, RegExp, string, string | null]> = [
    ['global row, alternative 1 (lead + two lookaheads)', GLOBAL_ROW, 'yarn global add pkg', 'yarn'],
    ['global row, alternative 1 with the flag before the verb', GLOBAL_ROW, 'npm x -g install', 'npm'],
    ['global row, alternative 2 (verb then flag)', GLOBAL_ROW, 'npm i -g pkg', 'npm i -g'],
    ['global row, alternative 2 with the verb on the next line', GLOBAL_ROW, 'npm\ninstall -g pkg', 'npm\ninstall -g'],
    ['global row, alternative 1 with a tail starting on the newline separator', GLOBAL_ROW, 'npm install\n-g', 'npm'],
    ['global row, alternative 2 with a tail starting on the newline separator', GLOBAL_ROW, 'npm i pkg\n-g', 'npm i pkg\n-g'],
    ['global row, tails only in another segment', GLOBAL_ROW, 'npm ls | install -g', null],
    ['global row, separator between verb and flag', GLOBAL_ROW, 'npm i pkg; -g', null],
    ['global row, second statement matches', GLOBAL_ROW, 'npm ls ; npm i -g pkg', 'npm i -g'],
    ['local row, verb in the same segment', LOCAL_ROW, 'npm ls ci', 'npm ls ci'],
    ['local row, verb only after a pipe', LOCAL_ROW, 'npm ls | ci', null],
    ['local row, verb only on the next line', LOCAL_ROW, 'npm ls\nci', null],
    ['local row, greedy span to the last verb', LOCAL_ROW, 'npm i x add y; install z | i', 'npm i x add y; install'],
  ];

  it.each(named)('%s', (_label, row, text, first) => {
    const plain = new RegExp(row.source, row.flags).exec(text);
    expect(plain?.[0] ?? null).toBe(first);
    const froms = Array.from({ length: text.length + 1 }, (_, i) => i);
    assertSame(row, text, froms);
  });

  it('agrees on every string of the guard test files and corpora', () => {
    const inputs = [...new Set([...harvestedLiterals(), ...corpusStrings()])];
    expect(inputs.length).toBeGreaterThan(1000);
    // eslint-disable-next-line no-console
    console.log(`[#519] differential: ${inputs.length} corpus and test-file strings x ${ROWS.length} rows, ${RANDOM_FROMS + 1} starts each`);
    const next = rng(SEED ^ 0x5a5a);
    __rowScanForTest.reset();
    for (const text of inputs) for (const row of ROWS) assertSame(row, text, randomFroms(text, next));
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  });

  it(`agrees on ${RANDOM_CASES} seeded random commands (seed ${SEED}); each row both hits and misses`, () => {
    const next = rng(SEED);
    const hits = new Map<RegExp, number>(ROWS.map((r) => [r, 0]));
    __rowScanForTest.reset();
    for (let c = 0; c < RANDOM_CASES; c++) {
      const text = randomCommand(next);
      for (const row of ROWS) {
        assertSame(row, text, randomFroms(text, next));
        if (new RegExp(row.source, row.flags).test(text)) hits.set(row, hits.get(row)! + 1);
      }
    }
    // Neither outcome may be rare for either row: at least 5% hits and 5% misses each.
    for (const row of ROWS) {
      const h = hits.get(row)!;
      expect({ row: row.source.slice(0, 40), hits: h >= RANDOM_CASES / 20, misses: RANDOM_CASES - h >= RANDOM_CASES / 20 })
        .toEqual({ row: row.source.slice(0, 40), hits: true, misses: true });
    }
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  }, 120_000);

  it('agrees on every string of up to 4 tokens over 12 tokens, at every start', () => {
    const TOKENS = ['npm', 'yarn', ' ', '\n', 'i', '-g', 'install', 'global', 'add', ';', '|', 'ci'];
    let strings = 0;
    let comparisons = 0;
    let layer = [''];
    for (let k = 1; k <= 4; k++) {
      const nextLayer: string[] = [];
      for (const prefix of layer) for (const t of TOKENS) nextLayer.push(prefix + t);
      layer = nextLayer;
      for (const text of layer) {
        strings++;
        for (const row of ROWS) {
          const live = __rowScanForTest.open(row, text);
          const g = new RegExp(row.source, row.flags + 'g');
          for (let from = 0; from <= text.length; from++) {
            g.lastIndex = from;
            const a = g.exec(text);
            const b = live.exec(from);
            comparisons++;
            if ((a === null) !== (b === null) || (a && b && (a.index !== b.index || a[0] !== b[0] || a.length !== b.length))) {
              expect({ row: row.source, text, from, m: shape(b) }).toEqual({ row: row.source, text, from, m: shape(a) });
            }
          }
          assertSame(row, text, [0]);
        }
      }
    }
    // eslint-disable-next-line no-console
    console.log(`[#519] enumeration: ${strings} strings, ${comparisons} start comparisons`);
    expect(strings).toBe(12 + 12 ** 2 + 12 ** 3 + 12 ** 4);
  }, 120_000);

  it('agrees when live scans of both rows, on the same and on different texts, are interleaved', () => {
    const next = rng(SEED + 1);
    __rowScanForTest.reset();
    for (let c = 0; c < 2000; c++) {
      const texts = [randomCommand(next), randomCommand(next)];
      const live = [
        { row: GLOBAL_ROW, text: texts[0]! }, { row: LOCAL_ROW, text: texts[0]! },
        { row: GLOBAL_ROW, text: texts[1]! }, { row: LOCAL_ROW, text: texts[1]! },
      ].map((l) => ({ ...l, scan: __rowScanForTest.open(l.row, l.text) }));
      for (let k = 0; k < 16; k++) {
        const l = live[Math.floor(next() * live.length)]!;
        const from = Math.floor(next() * (l.text.length + 1)); // forwards and backwards
        const got = shape(l.scan.exec(from));
        const want = shape(plainFrom(l.row, l.text, from));
        if (JSON.stringify(got) !== JSON.stringify(want)) {
          expect({ row: l.row.source, text: l.text, from, m: got }).toEqual({ row: l.row.source, text: l.text, from, m: want });
        }
      }
    }
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  });

  // matchSpansClassified resumes the scan past a first match that is quoted
  // data. Each verdict below is main's (6a5e8f1f) verdict for the same call,
  // checked against main's build when this was written; `resumed` proves the
  // resumed search ran.
  const resumedCases: Array<[string, string, string, string]> = [
    ['echo "npm i -g alpha"; npm i -g beta', 'require_approval', 'dangerous', 'matched: "npm i -g"'],
    ["echo 'npm install -g alpha' && npm install -g beta", 'require_approval', 'dangerous', 'matched: "npm"'],
    ['printf \'%s\\n\' "yarn global add alpha" ; yarn global add beta', 'require_approval', 'dangerous', 'matched: "yarn"'],
  ];
  it.each(resumedCases)('resumed search in matchSpansClassified: %s', (command, decision, severity, matched) => {
    __rowScanForTest.meter(true);
    __rowScanForTest.reset();
    try {
      const v = evaluateToolCall('Bash', { command });
      expect({ decision: v.decision, severity: v.severity, signals: v.signals }).toEqual({
        decision, severity, signals: ['install-package-global'],
      });
      expect(String(v.reason)).toContain(matched);
      const c = __rowScanForTest.counters();
      expect(c.resumed).toBeGreaterThan(0);
      expect(c.fallbacks).toBe(0);
    } finally {
      __rowScanForTest.meter(false);
    }
  });
});

describe('#519 row scan: work is linear in the input (no clock)', () => {
  beforeAll(() => __rowScanForTest.meter(true));
  afterAll(() => __rowScanForTest.meter(false));

  const fixture = FROZEN_CORPUS.find((f) => f.id === '519/tokeniser-growth-repeated-word')!;
  /**
   * The metered charge for one whole evaluateToolCall, over every surface the
   * guard scans with these rows, may not exceed STEPS_PER_CHAR x the command
   * length. Each scan builds at most five position lists over the text (each
   * charged one full read), moves cursors at most once more over each list,
   * and charges each sticky run up to its bounding separator. Measured when
   * this was written: 4.0 to 9.67 per character, the same at every size.
   *
   * The same call also searches the other linear rows (row-finder-linear.test.ts).
   * None of their leading words occurs in these shapes, so each of them reads
   * the text once to build its leading-word list and stops: OTHER_ROWS more
   * per character (measured exactly that). Fixed, and the attached count is
   * asserted, so a new attachment fails here instead of loosening the bound.
   */
  const OTHER_ROWS = 8;
  it('exactly OTHER_ROWS other rows are searched linearly', () => {
    expect(__rowScanForTest.rows().length + __rowScanForTest.finderRows().length - ROWS.length).toBe(OTHER_ROWS);
  });
  const STEPS_PER_CHAR = 12 + OTHER_ROWS;
  /** The dense no-match input matches nothing, so no sticky run is charged (measured 6.62, plus OTHER_ROWS). */
  const NO_MATCH_STEPS_PER_CHAR = 8 + OTHER_ROWS;
  /** One row's scan of the dense no-match input on its own (measured 3.3 per row). */
  const ONE_ROW_NO_MATCH_STEPS_PER_CHAR = 6;

  it('dense no-match, one scan per row: no match, and at most a fixed charge per character', () => {
    for (const n of [400, 800, 1600, 3200]) {
      const text = 'x -g install | npm | '.repeat(n);
      for (const row of ROWS) {
        __rowScanForTest.reset();
        expect(__rowScanForTest.exec(row, text, 0)).toBeNull();
        const perChar = __rowScanForTest.counters().steps / text.length;
        expect({ n, row: row.source.slice(0, 40), perChar, bounded: perChar <= ONE_ROW_NO_MATCH_STEPS_PER_CHAR })
          .toMatchObject({ bounded: true });
      }
    }
  });

  const shapes: Array<[string, (n: number) => string, number[], number]> = [
    ['#519 fixture', (n) => fixture.build!(n).args.command as string, [2000, 4000, 8000], STEPS_PER_CHAR],
    ['dense no-match: leading words and tails in different segments', (n) => 'x -g install | npm | '.repeat(n), [400, 800, 1600], NO_MATCH_STEPS_PER_CHAR],
    ['fixture ending in a global flag', (n) => 'npm ls ' + 'npm '.repeat(n) + '-g', [2000, 4000, 8000], STEPS_PER_CHAR],
    ['words then a pipe to an install', (n) => 'npm ' + 'npm '.repeat(n) + '| npm ci', [2000, 4000, 8000], STEPS_PER_CHAR],
    ['quoted package-manager words', (n) => 'npm ls ' + '"npm" '.repeat(n) + 'x', [1000, 2000, 4000], STEPS_PER_CHAR],
    ['statements split by ;', (n) => 'npm ls' + ' ; npm'.repeat(n), [1500, 3000, 6000], STEPS_PER_CHAR],
    ['installs chained by &&', (n) => 'true' + ' && npm i'.repeat(n), [1000, 2000, 4000], STEPS_PER_CHAR],
    ['variables after the word', (n) => 'npm ' + '$VAR '.repeat(n) + 'other', [1500, 3000, 6000], STEPS_PER_CHAR],
    ['one global install per line', (n) => 'npm install -g pkg\n'.repeat(n), [400, 800, 1600], STEPS_PER_CHAR],
  ];

  const steps = (cmd: string): number => {
    __rowScanForTest.reset();
    // Default config, as the frozen corpus runs it.
    evaluateToolCall('Bash', { command: cmd });
    const c = __rowScanForTest.counters();
    expect(c.fallbacks).toBe(0);
    return c.steps;
  };

  it.each(shapes)('%s', (_label, make, sizes, perChar) => {
    const texts = sizes.map(make);
    const counts = texts.map(steps);
    const perUnit = counts.map((c, i) => Number((c / texts[i]!.length).toFixed(2)));
    const ratios = counts.slice(1).map((c, i) => Number((c / counts[i]!).toFixed(3)));
    const shown = { sizes, counts, perUnit, ratios };
    for (const c of counts) expect({ ...shown, counted: c > 0 }).toMatchObject({ counted: true });
    for (const r of ratios) expect({ ...shown, doubling: r <= 2.2 }).toMatchObject({ doubling: true });
    for (const u of perUnit) expect({ ...shown, perChar, bounded: u <= perChar }).toMatchObject({ bounded: true });
  });
});
