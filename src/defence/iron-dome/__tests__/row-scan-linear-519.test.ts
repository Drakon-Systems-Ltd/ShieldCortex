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
 *   1. both scans are attached, each to a row with byte-identical source and
 *      flags;
 *   2. differential: for every input, the scan returns exactly what the plain
 *      regex returns (index, matched text, groups) for a search from 0, for
 *      every match of a global iteration, and for a search from a random
 *      start. Inputs are every string literal of the guard test files that
 *      name a package manager, the guard precision corpus and the frozen
 *      corpus, plus SEEDED random strings biased to these rows' vocabulary.
 *      The defensive fallback never runs;
 *   3. linearity, with no clock: the scan's work counter at input size n and
 *      2n grows by at most 2.2 for the #519 fixture and sibling shapes.
 *      The counter counts the scan's own work. It cannot count the regex
 *      engine's backtracking, so the "before" side of #519 is the wall-clock
 *      report in the frozen corpus (ADR002_CORPUS_REPORT=1), not this test.
 *
 * Nothing here is executed as a command: inputs are classifier data only.
 */
import { describe, expect, it } from '@jest/globals';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateToolCall, __rowScanForTest } from '../tool-action-guard.js';
import { GUARD_PRECISION_CORPUS } from '../guard-precision-corpus.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';

const SEED = 519;
const RANDOM_CASES = 25_000;

const here = dirname(fileURLToPath(import.meta.url));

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
  ' ', '  ', '\t', ' ', ' ', '﻿', '\v',
  // quotes, substitutions, escapes, unicode
  "'", '"', '`', '$(', ')', '\\', '$VAR', '${X}', '<<EOF', 'EOF', 'é', 'ſ', 'K', 'ı', '\u{1F600}',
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
 * Throws on the first input where the scan and the plain regex disagree.
 * Compared as JSON (`groups` is undefined on both sides for these rows, and a
 * difference there would still show as a key present on one side only);
 * `expect` runs only on a mismatch, so it prints the full case.
 */
function assertSame(row: RegExp, text: string, next: () => number): void {
  const froms = [0, Math.floor(next() * (text.length + 1)), Math.floor(next() * (text.length + 1))];
  const scan = {
    at: froms.map((from) => shape(__rowScanForTest.exec(row, text, from))),
    all: __rowScanForTest.matchAll(row, text).map(shape),
  };
  const plain = {
    at: [shape(new RegExp(row.source, row.flags).exec(text)), ...froms.slice(1).map((from) => shape(plainFrom(row, text, from)))],
    all: [...text.matchAll(new RegExp(row.source, row.flags + 'g'))].map(shape),
  };
  if (JSON.stringify(scan) !== JSON.stringify(plain)) {
    expect({ row: row.source, text, froms, ...scan }).toEqual({ row: row.source, text, froms, ...plain });
  }
}

describe('#519 row scan: attachment', () => {
  it('both scans are attached, each to a table row with identical source and flags', () => {
    const specs = __rowScanForTest.specs();
    const rows = __rowScanForTest.rows();
    expect(specs).toHaveLength(2);
    expect(rows).toHaveLength(2);
    for (const spec of specs) {
      const row = rows.find((r) => r.source === spec.source);
      expect({ source: spec.source, flags: row?.flags }).toEqual({ source: spec.source, flags: spec.flags });
    }
  });
});

describe('#519 row scan: differential against the plain regex', () => {
  const rows = __rowScanForTest.rows();

  it('agrees on every string of the guard test files and corpora', () => {
    const inputs = [...new Set([...harvestedLiterals(), ...corpusStrings()])];
    expect(inputs.length).toBeGreaterThan(1000);
    // eslint-disable-next-line no-console
    console.log(`[#519] differential: ${inputs.length} corpus and test-file strings x ${rows.length} rows`);
    const next = rng(SEED ^ 0x5a5a);
    __rowScanForTest.reset();
    for (const text of inputs) for (const row of rows) assertSame(row, text, next);
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  });

  it(`agrees on ${RANDOM_CASES} seeded random commands (seed ${SEED})`, () => {
    const next = rng(SEED);
    let matched = 0;
    __rowScanForTest.reset();
    for (let c = 0; c < RANDOM_CASES; c++) {
      const text = randomCommand(next);
      for (const row of rows) {
        assertSame(row, text, next);
        if (row.test(text)) matched++;
      }
    }
    // The generator must exercise both outcomes, not just the no-match path.
    expect(matched).toBeGreaterThan(RANDOM_CASES / 10);
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  }, 120_000);
});

describe('#519 row scan: work grows linearly (no clock)', () => {
  const fixture = FROZEN_CORPUS.find((f) => f.id === '519/tokeniser-growth-repeated-word')!;
  const shapes: Array<[string, (n: number) => string, number[]]> = [
    ['#519 fixture', (n) => fixture.build!(n).args.command as string, [2000, 4000, 8000]],
    ['fixture ending in a global flag', (n) => 'npm ls ' + 'npm '.repeat(n) + '-g', [2000, 4000, 8000]],
    ['words then a pipe to an install', (n) => 'npm ' + 'npm '.repeat(n) + '| npm ci', [2000, 4000, 8000]],
    ['quoted package-manager words', (n) => 'npm ls ' + '"npm" '.repeat(n) + 'x', [1000, 2000, 4000]],
    ['statements split by ;', (n) => 'npm ls' + ' ; npm'.repeat(n), [1500, 3000, 6000]],
    ['installs chained by &&', (n) => 'true' + ' && npm i'.repeat(n), [1000, 2000, 4000]],
    ['variables after the word', (n) => 'npm ' + '$VAR '.repeat(n) + 'other', [1500, 3000, 6000]],
    ['one global install per line', (n) => 'npm install -g pkg\n'.repeat(n), [400, 800, 1600]],
  ];

  const steps = (cmd: string): number => {
    __rowScanForTest.reset();
    // Default config, as the frozen corpus runs it.
    evaluateToolCall('Bash', { command: cmd });
    const c = __rowScanForTest.counters();
    expect(c.fallbacks).toBe(0);
    return c.steps;
  };

  it.each(shapes)('%s', (_label, make, sizes) => {
    const counts = sizes.map((n) => steps(make(n)));
    for (const c of counts) expect(c).toBeGreaterThan(0);
    const ratios = counts.slice(1).map((c, i) => c / counts[i]!);
    const shown = { sizes, counts, ratios: ratios.map((r) => Number(r.toFixed(3))) };
    for (const r of ratios) expect({ ...shown, within: r <= 2.2 }).toMatchObject({ within: true });
  });
});
