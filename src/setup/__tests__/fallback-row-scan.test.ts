/**
 * Outage fallback rows answered by a forward pass (refs #1065).
 *
 * The launcher's LAUNCHER_CATASTROPHIC_PATTERNS and the hook's
 * FALLBACK_CATASTROPHIC_PATTERNS (identical; held so by
 * pre-tool-hook-load-failure-511) answer three rows through a linear check:
 * src/setup/fallback-row-scan.ts for the launcher and its plain-JavaScript
 * twin scripts/lib/fallback-row-scan.mjs for the hook. This suite holds:
 *
 *   1. attachment: each copy attaches exactly its three checks, each to one
 *      row of the list, and only on identical source and flags; every
 *      hand-copied piece is a verbatim piece of its row, every regex the copy
 *      runs has the row's case flag, and every hand-coded character test
 *      equals its regex class on every UTF-16 code unit;
 *   2. differential: on every input both copies give the same answer as
 *      `pattern.test(text)`, from the start and from at least 8 random starts
 *      (a suffix of the input), over the guard corpora, named edge cases,
 *      SEEDED random strings biased to each row's vocabulary with lone
 *      surrogates and Unicode whitespace (each row must hit and miss at least
 *      5% each), and every string of up to 4 tokens over a vocabulary biased
 *      to these rows;
 *   3. linearity, with no clock: with the test meter on (off by default),
 *      every list and table build, pointer move, candidate and sticky probe is
 *      charged. At n, 2n and 4n the charge grows by at most 2.2 per doubling
 *      and never exceeds a fixed multiple of the input length, including a
 *      dense input that matches nothing;
 *   4. the launcher's match on a long input gives the same verdict.
 *
 * Nothing here is executed as a command: inputs are classifier data only.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { LAUNCHER_CATASTROPHIC_PATTERNS, launcherCatastrophicMatch, loadLauncherRowScan } from '../hooks.js';
import * as launcherCopy from '../fallback-row-scan.js';
import { GUARD_PRECISION_CORPUS } from '../../defence/iron-dome/guard-precision-corpus.js';
import { FROZEN_CORPUS } from '../../defence/iron-dome/__tests__/fixtures/adr002/index.js';

type Hooks = {
  meter(on: boolean): void;
  steps(): number;
  reset(): void;
  rows(): Array<{ source: string; flags: string; sep: string; pieces: string[] }>;
  regexes(): RegExp[];
  classes(): Array<{ re: RegExp; test: (c: number) => boolean }>;
};
type Copy = {
  __fallbackRowScanForTest: Hooks;
  fallbackRowCheckFor: (p: RegExp) => ((text: string) => boolean) | null;
  fallbackRowTest: (p: RegExp, text: string) => boolean;
  recursiveForceRowTest: (text: string) => boolean;
  rootTargetRowTest: (text: string) => boolean;
  recursiveRootRowTest: (text: string) => boolean;
};

const SEED = 1065_43;
const RANDOM_CASES = 25_000;
const RANDOM_FROMS = 8;
const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const loadHookCopy = async (): Promise<Copy> =>
  (await import(pathToFileURL(join(repoRoot, 'scripts', 'lib', 'fallback-row-scan.mjs')).href)) as Copy;

const RM = ['r', 'm'].join('');
const CH = ['ch', 'mod'].join('');
const o = ['-r', 'f'].join('');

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

const FAMILY = {
  rm: [
    RM, RM, RM, RM.toUpperCase(), 'Rm', 'x' + RM, RM + 'x', RM + '_', '-' + RM,
    o, '-fr', '-Rf', '-rF', '-r', '-f', '-R', '-rx', '-xfr', '-rfv', '-v', '-a', '-1', '-_', '-',
    'a' + o, '.' + o, '/' + o, '-' + o, '-r-f', 'x.-fr',
    '--recursive', '--force', '--RECURSIVE', '--Force', '--recursively', '--forced', '--',
    '/', '~', '$HOME', '$home', '$HOMEx', '/*', '*', './*', './', '.', '..', '/tmp', '~/x', '/.', '*/', '//',
  ],
  ch: [
    CH, CH, CH, 'chown', 'CHMOD', 'Chown', 'x' + CH, CH + 'x', '-R', '-R', '-r', '-xRx', '-Rv', '-v', '-', '-R-',
    '--recursive', '--recursivex', '--RECURSIVE', 'R', '/', '/', '/', '/x', '/*', '//', '755', 'u+x', 'a-R',
  ],
};
const NOISE = [
  // separators
  '|', '||', ';', '&', '&&', '\n', '\r\n',
  // whitespace that \s matches, including Unicode whitespace
  ' ', ' ', ' ', '  ', '\t', '\v', '\f', ' ', ' ', ' ', ' ', ' ', ' ', '　', '﻿',
  // quotes, substitutions, escapes, unicode, lone surrogates
  '"', "'", '`', '$(', ')', '(', '\\', '#', '=', 'x', 'a', '_', '1', 'echo', 'sudo', 'é', 'ſ', 'K', 'ı',
  '\u{1F600}', '\ud800', '\udfff', 'a\ud83d', '\ude00b', '‐',
];

function randomCommand(next: () => number, family: string[]): string {
  const n = 1 + Math.floor(next() * 16);
  let s = '';
  for (let i = 0; i < n; i++) {
    const pool = next() < 0.75 ? family : NOISE;
    const glue = next() < 0.7 ? ' ' : next() < 0.5 ? '' : NOISE[Math.floor(next() * NOISE.length)]!;
    s += glue + pool[Math.floor(next() * pool.length)]!;
  }
  return s;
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
  }
  return out;
}

function edgeCases(): string[] {
  return [
    '', RM, `${RM} `, `${RM} ${o}`, `${RM} ${o} /`, `${RM} -fr x`, `${RM} -x${o}`, `${RM} a${o}`, `${RM} .${o}`,
    `${RM} /${o}`, `${RM} -${o}`, `${RM} -r_f`, `${RM} --recursive --force x`, `${RM} --recursive x; --force`,
    `${RM} x --recursive\n--force`, `--recursive --force ${RM}`, `${RM} --RECURSIVE --FORCE`, `x${RM} ${o}`, `${RM}${o}`,
    `${RM} /`, `${RM} ~`, `${RM} $HOME`, `${RM} $home`, `${RM} $HOMEx`, `${RM} /*`, `${RM} *`, `${RM} ./*`, `${RM} ./`,
    `${RM} .`, `${RM} /tmp`, `${RM} / `, `${RM} /\n`, `${RM}\n/`, `${RM} -a /`, `${RM} -a\n-b\n/`, `${RM}\n-a\n/`,
    `${RM} -a -`, `${RM} -a /x`, `${RM} x;/`, `${RM} x |/`, `${RM} x\n/`, `${RM} 　/`, `${RM} é ~`,
    `${RM} ſ ${o}`, `${RM} ${RM} ${RM} /`, `${RM} -- /`, `${RM} -é /`, `${RM} \ud800 ${o}`, `${RM} -\ud800rf /`,
    `${RM} /﻿`, `${RM} -a /`, `${RM}  /`, `${RM} ./* `,
    CH, `${CH} -R /`, `${CH} -R /x`, `${CH} -R x /`, `${CH} -R\n/`, `${CH} x\n-R /`, `${CH} -R; /`, `${CH} --recursive /`,
    `${CH} --recursivex /`, `${CH} -r /`, `${CH} -xRx /`, `${CH} a-R /`, `${CH} -R /\n`, `${CH} -R / x`, `${CH} -R //`,
    `${CH} -R /*`, `${CH}x -R /`, `x${CH} -R /`, `chown -R /`, `${CH} / -R`, `${CH} -R -v /`, `${CH} -R　/`,
    `${CH} -R ${CH} /`, `${CH} 755 -R /`, `${CH} -R / `, `${CH} -R ‐/`, `${CH} -R\ud800 /`, `${CH} -R / `,
  ];
}

function randomFroms(text: string, next: () => number): number[] {
  const froms = [0];
  for (let k = 0; k < RANDOM_FROMS; k++) froms.push(Math.floor(next() * (text.length + 1)));
  return froms;
}

const copies = async (): Promise<Copy[]> => [launcherCopy as unknown as Copy, await loadHookCopy()];
const coveredRows = (copy: Copy): RegExp[] =>
  LAUNCHER_CATASTROPHIC_PATTERNS.filter((p) => copy.fallbackRowCheckFor(p) !== null);
const familyOf = (row: RegExp): string[] => (/^\\bch/.test(row.source) ? FAMILY.ch : FAMILY.rm);

/** Both copies give `row.test(text.slice(from))` for each start; returns the answer from 0. */
function assertSame(all: Copy[], row: RegExp, text: string, froms: number[] = [0]): boolean {
  let first = false;
  for (const from of froms) {
    const t = text.slice(from);
    const want = new RegExp(row.source, row.flags).test(t);
    if (from === 0) first = want;
    for (const copy of all) {
      const got = copy.fallbackRowTest(row, t);
      if (got !== want) expect({ row: row.source, text: t, got }).toEqual({ row: row.source, text: t, got: want });
    }
  }
  return first;
}

describe('outage fallback rows: attachment', () => {
  it('each copy attaches exactly three checks, each to one row, on identical source and flags only', async () => {
    for (const copy of await copies()) {
      const attached = LAUNCHER_CATASTROPHIC_PATTERNS.map((p) => copy.fallbackRowCheckFor(p));
      const checks = [copy.recursiveForceRowTest, copy.rootTargetRowTest, copy.recursiveRootRowTest];
      expect(attached.filter((c) => c !== null)).toHaveLength(3);
      for (const check of checks) expect(attached.filter((c) => c === check)).toHaveLength(1);
      for (const p of LAUNCHER_CATASTROPHIC_PATTERNS) {
        if (copy.fallbackRowCheckFor(p) === null) continue;
        expect(copy.fallbackRowCheckFor(new RegExp(p.source, 'gi'))).toBeNull();
        expect(copy.fallbackRowCheckFor(new RegExp(p.source))).toBeNull();
        expect(copy.fallbackRowCheckFor(new RegExp(p.source + '(?:)', 'i'))).toBeNull();
      }
    }
  });

  it('every hand-copied piece of each copy is a verbatim piece of its row', async () => {
    for (const copy of await copies()) {
      const described = copy.__fallbackRowScanForTest.rows();
      expect(described).toHaveLength(3);
      for (const d of described) {
        const row = LAUNCHER_CATASTROPHIC_PATTERNS.find((p) => p.source === d.source && p.flags === d.flags);
        expect({ source: d.source, inList: row !== undefined }).toEqual({ source: d.source, inList: true });
        expect(copy.fallbackRowCheckFor(row!)).not.toBeNull();
        for (const piece of d.pieces) {
          expect({ row: d.source, piece, inRow: d.source.includes(piece) }).toEqual({ row: d.source, piece, inRow: true });
        }
        // The separator class is exactly the class every negated span of the row excludes.
        const spans = [...d.source.matchAll(/\[\^([^\]]*)\]\*/g)].map((m) => `[${m[1]}]`);
        expect(spans.length).toBeGreaterThan(0);
        for (const span of spans) expect({ row: d.source, span }).toEqual({ row: d.source, span: d.sep });
      }
    }
  });

  it('every regex a copy runs has the rows\' case flag (or a class the flag cannot change)', async () => {
    for (const copy of await copies()) {
      for (const re of copy.__fallbackRowScanForTest.regexes()) {
        if (re.flags.includes('i')) continue;
        // Only the separator class runs without i: the flag changes none of its members.
        const withI = new RegExp(`^(?:${re.source})$`, 'i');
        const without = new RegExp(`^(?:${re.source})$`);
        const differ: number[] = [];
        for (let c = 0; c <= 0xffff; c++) if (withI.test(String.fromCharCode(c)) !== without.test(String.fromCharCode(c))) differ.push(c);
        expect({ re: re.source, differ }).toEqual({ re: re.source, differ: [] });
      }
    }
  });

  it('every hand-coded character test equals its regex class on every UTF-16 code unit', async () => {
    for (const copy of await copies()) {
      const rows = copy.__fallbackRowScanForTest.rows();
      for (const { re, test } of copy.__fallbackRowScanForTest.classes()) {
        expect({ cls: re.source, inARow: rows.some((d) => d.source.includes(re.source)) }).toEqual({ cls: re.source, inARow: true });
        expect(re.flags).toBe('i');
        const exact = new RegExp(`^(?:${re.source})$`, re.flags);
        const wrong: number[] = [];
        for (let c = 0; c <= 0xffff; c++) if (exact.test(String.fromCharCode(c)) !== test(c)) wrong.push(c);
        expect({ cls: re.source, wrong }).toEqual({ cls: re.source, wrong: [] });
      }
    }
  });
});

describe('outage fallback rows: differential against the plain regex', () => {
  it('agrees on the guard corpora and the named edge cases, from 0 and 8 random starts', async () => {
    const all = await copies();
    const inputs = [...corpusStrings(), ...edgeCases()];
    expect(inputs.length).toBeGreaterThan(500);
    const next = rng(SEED ^ 0x5a5a);
    for (const row of coveredRows(all[0]!)) {
      let hits = 0;
      for (const text of inputs) if (assertSame(all, row, text, randomFroms(text, next))) hits++;
      expect(hits).toBeGreaterThan(0);
    }
  });

  it('agrees on the named edge cases from every start', async () => {
    const all = await copies();
    for (const row of coveredRows(all[0]!)) {
      for (const text of edgeCases()) assertSame(all, row, text, Array.from({ length: text.length + 1 }, (_, i) => i));
    }
  });

  it(`agrees on ${RANDOM_CASES} seeded random commands per row (seed ${SEED}); each row hits and misses at least 5%`, async () => {
    const all = await copies();
    const next = rng(SEED);
    const tally: Array<{ row: string; hits: number; misses: number }> = [];
    for (const row of coveredRows(all[0]!)) {
      let hits = 0;
      for (let i = 0; i < RANDOM_CASES; i++) {
        const text = randomCommand(next, familyOf(row));
        if (assertSame(all, row, text, randomFroms(text, next))) hits++;
      }
      tally.push({ row: row.source.slice(0, 32), hits, misses: RANDOM_CASES - hits });
    }
    // eslint-disable-next-line no-console
    console.log('[fallback rows] random hits/misses per row', JSON.stringify(tally));
    for (const t of tally) {
      expect({ ...t, floors: t.hits >= RANDOM_CASES / 20 && t.misses >= RANDOM_CASES / 20 }).toMatchObject({ floors: true });
    }
  }, 300_000);

  it('agrees on every string of up to 4 tokens over 12 tokens per family, at every start', async () => {
    const all = await copies();
    const TOKENS = {
      rm: [RM, ' ', '\n', o, '-r', '--recursive', '--force', '/', '~', ';', '-', 'x'],
      ch: [CH, ' ', '\n', '-R', '-r', '--recursive', '/', '/x', ';', '-', 'x', 'a-R'],
    };
    let strings = 0;
    for (const [family, tokens] of Object.entries(TOKENS)) {
      const rows = coveredRows(all[0]!).filter((r) => (family === 'ch') === /^\\bch/.test(r.source));
      expect(rows.length).toBeGreaterThan(0);
      let layer = [''];
      for (let k = 1; k <= 4; k++) {
        const nextLayer: string[] = [];
        for (const prefix of layer) for (const t of tokens) nextLayer.push(prefix + t);
        layer = nextLayer;
        for (const text of layer) {
          strings++;
          const froms = Array.from({ length: text.length + 1 }, (_, i) => i);
          for (const row of rows) assertSame(all, row, text, froms);
        }
      }
    }
    expect(strings).toBe(2 * (12 + 12 ** 2 + 12 ** 3 + 12 ** 4));
  }, 300_000);
});

describe('outage fallback rows: work is linear in the input (no clock)', () => {
  let all: Copy[] = [];
  beforeAll(async () => {
    all = await copies();
    for (const copy of all) copy.__fallbackRowScanForTest.meter(true);
  });
  afterAll(() => {
    for (const copy of all) copy.__fallbackRowScanForTest.meter(false);
  });

  /** One check on its own, over any shape below (measured at most 11.0). */
  const ONE_ROW_STEPS_PER_CHAR = 14;
  /** One check over the dense input that matches nothing (measured at most 6.6). */
  const NO_MATCH_STEPS_PER_CHAR = 8;
  /** Shape A: a dense input that no check matches. */
  const dense = (n: number): string => `x ${o} --recursive --force -R / ~ | ${RM} | ${CH} | `.repeat(n);

  const stepsOf = (copy: Copy, row: RegExp, text: string): number => {
    const hooks = copy.__fallbackRowScanForTest;
    hooks.reset();
    copy.fallbackRowTest(row, text);
    return hooks.steps();
  };

  it('charges nothing while the meter is off', async () => {
    for (const copy of await copies()) {
      copy.__fallbackRowScanForTest.meter(false);
      copy.__fallbackRowScanForTest.reset();
      for (const row of coveredRows(copy)) copy.fallbackRowTest(row, `${RM} -a ${o} / ; ${CH} -R /`);
      expect(copy.__fallbackRowScanForTest.steps()).toBe(0);
      copy.__fallbackRowScanForTest.meter(true);
    }
  });

  it('shape A: no match, and at most a fixed charge per character, per row', () => {
    for (const n of [100, 200, 400, 800]) {
      const text = dense(n);
      for (const copy of all) {
        for (const row of coveredRows(copy)) {
          expect(new RegExp(row.source, row.flags).test(text)).toBe(false);
          const perChar = stepsOf(copy, row, text) / text.length;
          expect({ n, row: row.source.slice(0, 32), perChar, bounded: perChar <= NO_MATCH_STEPS_PER_CHAR })
            .toMatchObject({ bounded: true });
        }
      }
    }
  });

  const shapes: Array<[string, (n: number) => string, number[]]> = [
    ['shape A', dense, [100, 200, 400]],
    ['shape B', (n) => `${RM} `.repeat(n), [1000, 2000, 4000]],
    ['shape C', (n) => `${RM} `.repeat(n) + '/', [1000, 2000, 4000]],
    ['shape D', (n) => `${RM} -a `.repeat(n), [1000, 2000, 4000]],
    ['shape E', (n) => RM + ' -a'.repeat(n), [1000, 2000, 4000]],
    ['shape F', (n) => RM + ' -a\n'.repeat(n) + 'x', [1000, 2000, 4000]],
    ['shape G', (n) => `${RM} -` + 'r'.repeat(n), [2000, 4000, 8000]],
    ['shape H', (n) => `${RM} --recursive `.repeat(n), [500, 1000, 2000]],
    ['shape I', (n) => `${RM} ` + ' 　\n'.repeat(n) + 'x', [1000, 2000, 4000]],
    ['shape J', (n) => `${CH} -R `.repeat(n), [1000, 2000, 4000]],
    ['shape K', (n) => `${CH} -R x `.repeat(n), [1000, 2000, 4000]],
    ['shape L', (n) => `${CH} -R` + ' '.repeat(n) + 'x', [2000, 4000, 8000]],
    ['shape M', (n) => `${RM} ` + ' '.repeat(n), [2000, 4000, 8000]],
  ];

  it.each(shapes)('%s: every check, both copies', (_label, make, sizes) => {
    const texts = sizes.map(make);
    for (const copy of all) {
      for (const row of coveredRows(copy)) {
        const counts = texts.map((t) => stepsOf(copy, row, t));
        const perUnit = counts.map((c, i) => Number((c / texts[i]!.length).toFixed(2)));
        const ratios = counts.slice(1).map((c, i) => Number((c / Math.max(1, counts[i]!)).toFixed(3)));
        const shown = { row: row.source.slice(0, 32), sizes, counts, perUnit, ratios };
        for (const c of counts) expect({ ...shown, counted: c > 0 }).toMatchObject({ counted: true });
        for (const r of ratios) expect({ ...shown, doubling: r <= 2.2 }).toMatchObject({ doubling: true });
        for (const u of perUnit) expect({ ...shown, bounded: u <= ONE_ROW_STEPS_PER_CHAR }).toMatchObject({ bounded: true });
      }
    }
  });
});

describe('outage fallback rows: long inputs', () => {
  beforeAll(async () => {
    expect(await loadLauncherRowScan()).toBe(true);
  });
  const repeat = (unit: string, n: number) => unit.repeat(Math.ceil(n / unit.length)).slice(0, n);
  const shapes: Array<[string, string]> = [
    ['shape B', repeat(`${RM} `, 4096)],
    ['shape D', repeat(`${RM} -a `, 4096)],
    ['shape E', RM + repeat(' -a', 4095)],
    ['shape H', repeat(`${RM} --recursive `, 4096)],
    ['shape J', repeat(`${CH} -R `, 4096)],
    ['shape K', repeat(`${CH} -R x `, 4096)],
  ];

  it.each(shapes)('%s: same verdict', (_label, command) => {
    const payload = JSON.stringify({ tool_name: 'Bash', tool_input: { command } });
    const verdict = launcherCatastrophicMatch(payload);
    const plain = LAUNCHER_CATASTROPHIC_PATTERNS.filter((p) => launcherCopy.fallbackRowCheckFor(p) === null)
      .some((p) => p.test(command.slice(0, 4096)));
    const linear = LAUNCHER_CATASTROPHIC_PATTERNS.filter((p) => launcherCopy.fallbackRowCheckFor(p) !== null)
      .some((p) => launcherCopy.fallbackRowTest(p, command.slice(0, 4096)));
    expect(verdict).toBe(plain || linear);
  });

  // Wall-clock smoke test: the meter counts what the checks charge; this
  // catches what it cannot see (an expensive native search, an unmetered
  // pass). Generous and load-tolerant: well under a second per fixed input.
  it.each(shapes)('%s: a whole launcher scan stays under one second', (_label, command) => {
    const payload = JSON.stringify({ tool_name: 'Bash', tool_input: { command } });
    launcherCatastrophicMatch(payload);
    const started = performance.now();
    launcherCatastrophicMatch(payload);
    const ms = performance.now() - started;
    expect({ ms, underOneSecond: ms < 1000 }).toMatchObject({ underOneSecond: true });
  });
});
