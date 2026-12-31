/**
 * Linear row searches beyond the two #519 rows (refs #1065).
 *
 * Nine more table rows are searched without running their regex unanchored
 * (see `RowScan`, `SINGLE_TAIL_SCANS` and the row finders in
 * tool-action-guard.ts):
 *
 *   - six rows through RowScan, unchanged: a leading word, a span that cannot
 *     cross the row's separators, one tail; the row's own regex then runs
 *     sticky at the computed start;
 *   - two CATASTROPHIC `rm` rows and the DANGEROUS `decode-pipe-to-shell` row
 *     through a finder that computes the match itself, with forward-only
 *     cursors.
 *
 * This suite holds:
 *
 *   1. attachment: every spec and finder is attached to exactly one table row
 *      with identical source and flags; every hand-copied piece (leading word,
 *      separator class, tails, literals, target group) is a verbatim piece of
 *      its row; every hand-coded character class equals the regex class it
 *      stands for on every UTF-16 code unit;
 *   2. differential: for every input the search returns exactly what the plain
 *      regex returns (null, index, matched text, groups), from 0, from at least
 *      8 random starts, and over a whole global iteration. Inputs: named edge
 *      cases at every start, the string literals of the guard test files that
 *      name one of these rows' words, the guard precision and frozen corpora,
 *      SEEDED random strings biased to each row's vocabulary (with lone
 *      surrogates and Unicode whitespace; each row must hit and miss at least
 *      5% each), an exhaustive enumeration of short token strings at every
 *      start, and interleaved live searches. RowScan's fallback never runs;
 *   3. linearity, with no clock: with the test meter on (it is off by default,
 *      and then nothing is charged), every list and table build, cursor move,
 *      candidate, probe, sticky run and match copy is charged. At n and 2n the
 *      charge grows by at most 2.2 and never exceeds a fixed multiple of the
 *      input length, including a dense input that matches nothing.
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

const SEED = 1065_42;
const RANDOM_CASES = 25_000;
const RANDOM_FROMS = 8;
const here = dirname(fileURLToPath(import.meta.url));

const RM = ['r', 'm'].join('');
const O = ['-r', 'f'].join('');
const isPackageRow = (row: RegExp): boolean => /^\\b\(\?:npm\|yarn\|pnpm\|bun\)\\b/.test(row.source);

/** The RowScan rows this suite covers: all but the two #519 rows. */
const SCAN_ROWS = __rowScanForTest.rows().filter((r) => !isPackageRow(r));
const SCAN_SPECS = __rowScanForTest.specs().filter((s) => !isPackageRow(s.row));
const FINDER_ROWS = __rowScanForTest.finderRows();
const FINDER_SPECS = __rowScanForTest.finderSpecs();
const COVERED = [...SCAN_ROWS, ...FINDER_ROWS];

/** The vocabulary family of a row, by its leading word. */
function familyOf(row: RegExp): keyof typeof FAMILY {
  if (row.source.startsWith('\\brm\\b')) return 'rm';
  if (row.source.startsWith('\\bdd\\b')) return 'dd';
  if (row.source.startsWith('\\b(?:shred|wipe)\\b')) return 'shred';
  if (row.source.startsWith('\\btruncate\\b')) return 'truncate';
  if (row.source.startsWith('\\bgit\\b')) return 'git';
  if (row.source.startsWith('\\bpip')) return 'pip';
  if (row.source.startsWith('\\b(?:base64|openssl|xxd|cat|http)\\b')) return 'decode';
  throw new Error(`no family for ${row.source}`);
}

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

// Vocabulary per row family, then noise shared by all. Words that matter to a
// row (its leading word, option spellings, targets, tails, near misses) are
// drawn more often than noise, so matches and misses are both common.
const FAMILY = {
  rm: [
    RM, RM, RM, RM.toUpperCase(), 'Rm', 'x' + RM, RM + 'x', RM + '_', '-' + RM,
    O, '-fr', '-Rf', '-rF', '-r', '-f', '-R', '-rx', '-xfr', '-rfv', '-v', '-a', '-1', '-_', '-',
    'a' + O, '.' + O, '/' + O, '-' + O, '-r-f', 'x.-fr',
    '--recursive', '--force', '--RECURSIVE', '--Force', '--recursively', '--forced', '--recurs', '--',
    '/', '/', '~', '$HOME', '$home', '$HOMEx', '/*', '*', './*', './', '.', '..', '../', '.git', '/tmp', '~/x', '$HOME/x', '/.', '*/',
  ],
  dd: ['dd', 'dd', 'DD', 'xdd', 'of=/dev/sda', 'of=/dev/nvme0n1', 'of=/dev/null', 'OF=/dev/sdb', 'of=x', 'xof=/dev/sda', 'if=/dev/zero', 'of=', 'bs=1M', 'of=/dev/sdx'],
  shred: ['shred', 'shred', 'wipe', 'SHRED', 'shredx', '/dev/sdb', '/dev/null', '/dev/stdout', '/dev/fd/1', '/dev/', '/dev/nullx', '-n', '3', '/dev/stderr'],
  truncate: ['truncate', 'truncate', 'TRUNCATE', 'xtruncate', '-s', '-s0', '-s 0', '-s\t0', '-s\n0', '0', '01', '--size=0', '--size 0', '--size=01', '--size', 'f.log', '-s 1'],
  git: ['git', 'git', 'GIT', 'gitx', 'push', 'commit', 'reset', 'rebase', 'merge', 'checkout', 'pushx', 'status', 'log', '-C', 'origin', 'xpush'],
  pip: ['pip', 'pip', 'pip3', 'pip33', 'PIP', 'pipx', 'install', 'INSTALL', 'installs', 'uninstall', '-r', 'req.txt', 'xinstall'],
  decode: [
    'cat', 'cat', 'cat', 'CAT', 'base64', 'openssl', 'xxd', 'http', 'https', 'xcat', 'cat_', '-d',
    '|', '|', '|', '|sh', '| sh', '|\nsh', '|sh;', '| sh |', '|\tbash\n', '| sudo sh', '|sudo\n\tzsh -\n', '|a=b sh &', '| x', '|a=b|a=b| sh;', '|a=| sh;',
    'sh', 'bash', 'Sh', 'python3', 'python33', 'python', 'node', 'nodes', 'sh_', 'xsh', 'perl', 'sudo', 'sudo ', 'sudosh',
    'a=b', 'a=', 'a=b|c', 'a=|', '=b', 'A_1=;', 'a==', 'sh=x', '-', ' -', ' -\n', ' - ;', '-c', ';', '\n', ' \n ', '\n\n',
  ],
};
const NOISE = [
  // separators
  '|', '||', ';', '&', '&&', '\n', '\r\n',
  // whitespace that \s matches, including Unicode whitespace
  ' ', ' ', ' ', '  ', '\t', '\v', '\f', ' ', ' ', ' ', ' ', ' ', ' ', '　', '﻿',
  // quotes, substitutions, escapes, unicode, lone surrogates
  '"', "'", '`', '$(', ')', '(', '\\', '#', '=', 'x', 'a', 'echo', 'sudo', 'é', 'ſ', 'K', 'ı', '\u{1F600}',
  '\ud800', '\udfff', 'a\ud83d', '\ude00b',
];

function randomCommand(next: () => number, family: string[]): string {
  const n = 1 + Math.floor(next() * 24);
  let s = '';
  for (let i = 0; i < n; i++) {
    const pool = next() < 0.6 ? family : NOISE;
    const glue = next() < 0.7 ? ' ' : next() < 0.5 ? '' : NOISE[Math.floor(next() * NOISE.length)]!;
    s += glue + pool[Math.floor(next() * pool.length)]!;
  }
  return s;
}

/** Plain string literals of the guard test files that name one of the leading words. */
function harvestedLiterals(): string[] {
  const out: string[] = [];
  const lit = /'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\$]|\\.|\$(?!\{))*)`/g;
  const names = new RegExp(`\\b(?:${RM}|dd|shred|wipe|truncate|git|pip|base64|openssl|xxd|cat|http)\\b`, 'i');
  for (const dir of [here, join(here, '..', '..', '__tests__'), join(here, '..', '..', '..', '__tests__')]) {
    let files: string[];
    try { files = readdirSync(dir).filter((f) => f.endsWith('.test.ts')); } catch { continue; }
    for (const f of files) {
      const src = readFileSync(join(dir, f), 'utf8');
      if (!names.test(src)) continue;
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

/** Named edge cases, built from parts. */
function edgeCases(): string[] {
  return [
    '', RM, `${RM} `, `${RM} ${O}`, `${RM} ${O} /`, `${RM} -fr x`, `${RM} -Rf x`, `${RM} -r -f /`, `${RM} -x${O}`,
    `${RM} a${O}`, `${RM} .${O}`, `${RM} /${O}`, `${RM} -${O}`, `${RM} -r_f`, `${RM} -r1f`,
    `${RM} --recursive --force x`, `${RM} --force --recursive x`, `${RM} --recursive x; --force`, `${RM} --recursive | --force`,
    `${RM} x --recursive\n--force`, `--recursive --force ${RM}`, `${RM} --RECURSIVE --FORCE`, `${RM} --recursive ${RM} --force`,
    `${RM} x ${O}`, `${RM} x\n${O}`, `x${RM} ${O}`, `${RM}x ${O}`, `_${RM} ${O}`, `${RM}${O}`, `${RM}\t${O}`,
    `${RM} /`, `${RM} ~`, `${RM} $HOME`, `${RM} $home`, `${RM} $HOMEx`, `${RM} /*`, `${RM} *`, `${RM} ./*`, `${RM} ./`, `${RM} .`,
    `${RM} ..`, `${RM} ../`, `${RM} .git`, `${RM} /tmp`, `${RM} / `, `${RM} /\n`, `${RM}\n/`, `${RM} -a /`,
    `${RM} -a -b /`, `${RM} -a\n-b\n/`, `${RM}\n-a\n/`, `${RM} -a -b`, `${RM} -a -`, `${RM} -a /x`, `${RM} -a\t\t-b  ~ x`,
    `${RM} x / y`, `${RM} x;/`, `${RM} x |/`, `${RM} x\n/`, `${RM} -a\n/ ; ${RM} ~`, `${RM} /*x`, `${RM} ./*/`, `${RM} -- /`,
    `${RM} a b c ${RM} / ${RM} ~`, `${RM} ${RM} ${RM} /`, `${RM}  /`, `${RM} 　/`, `${RM} é ~`, `${RM} ſ ${O}`,
    `${RM} \ud800 ${O}`, `${RM} -\ud800rf /`, `${RM} /﻿`, `${RM} -a /`,
    'dd of=/dev/sda', 'dd if=x of=/dev/nvme0n1 bs=1M', 'dd of=/dev/null', 'dd x | of=/dev/sda', 'dd\nof=/dev/sda', 'dd of=x',
    'shred /dev/sdb', 'shred /dev/null', 'wipe /dev/sda', 'shred x; /dev/sdb', 'shred /dev/fd/1', 'shred /dev/fd/x',
    'truncate -s 0 f', 'truncate -s0 f', 'truncate --size=0 f', 'truncate --size 0 f', 'truncate -s 01 f', 'truncate -s\n0 f',
    'git push', 'git status | push', 'git log\npush', 'git x push y', 'git pushx', 'git -C d commit', 'git status; push',
    'pip install x', 'pip3 install x', 'pip33 install x', 'pip list | install', 'pip x; install', 'pip installs',
    // which pipe the match goes through
    'cat x | sh', 'cat x | sh | sh', 'cat x | sh | y', 'cat x | sh | y | bash; z', 'cat | x | y', 'cat x\n| sh', 'cat x | y\n | sh', 'cat a cat b | sh; cat c | sh',
    // blanks behind the pipe, across line breaks too
    'cat |\nsh', 'cat | \n\n \t sh -\n', 'cat |  sh', 'cat |\u00a0\u2003\u3000\ufeffsh', 'cat |\u200bsh', 'cat | \r\n sh\r\n', 'cat |\n\nx |sh',
    // assignments, also ones that hold pipes or read past the line
    'cat | a=b sh', 'cat |a= sh', 'cat |a=b\nc=d\n sh', 'cat|a=b|a=b|a=b sh', 'cat|a=|sh', 'cat|a=| sh', 'cat |a=b', 'cat |a=b ', 'cat |=b sh', 'cat |a-b=c sh', 'cat |sh=x sh', 'cat |sudo=1 sudo sh',
    'cat | sudo sh', 'cat | sudo\n\tsh', 'cat | sudosh', 'cat | sudo', 'cat | sudo a=b sh', 'cat | sudo sudo sh', 'cat | SUDO BASH',
    // both sides of the words
    'xcat | sh', 'cat_ | sh', 'cat- | sh', 'écat | sh', 'https | sh', 'http|sh', 'cat | xsh', 'cat | shx', 'cat | sh_', 'cat | shé', 'cat | sh.', 'cat | python3', 'cat | python33', 'cat | python', 'cat | \u017fh',
    // where the match ends
    'cat | sh ', 'cat | sh \n', 'cat | sh \n x', 'cat | sh \n \n x', 'cat | sh \n \n ;', 'cat | sh x\n', 'cat | sh -', 'cat | sh - ', 'cat | sh -\n x', 'cat | sh \n -', 'cat | sh \n - x', 'cat | sh \n - \n x', 'cat | sh -c', 'cat | sh-', 'cat | sh --',
    'cat | sh\r', 'cat | sh\rx', 'cat | sh\u2028', 'cat | sh\u2028x', 'cat | sh & x', 'cat | sh)', 'cat | sh || x', 'cat | sh\n;',
  ];
}

function randomFroms(text: string, next: () => number): number[] {
  const froms = [0];
  for (let k = 0; k < RANDOM_FROMS; k++) froms.push(Math.floor(next() * (text.length + 1)));
  return froms;
}

/**
 * Throws on the first input where the search and the plain regex disagree,
 * for a search from each of `froms` and for a whole global iteration.
 * Compared as JSON; `expect` runs only on a mismatch, so it prints the case.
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

/** The body of a zero-width lookahead source `(?=…)`. */
const lookaheadBody = (src: string): string => {
  expect(src.startsWith('(?=') && src.endsWith(')')).toBe(true);
  return src.slice(3, -1);
};

describe('linear row search: attachment', () => {
  it('six RowScan specs and three finders, each attached to exactly one row with identical source and flags', () => {
    expect(SCAN_SPECS).toHaveLength(6);
    expect(SCAN_ROWS).toHaveLength(6);
    expect(FINDER_SPECS).toHaveLength(3);
    expect(FINDER_ROWS).toHaveLength(3);
    for (const spec of [...SCAN_SPECS, ...FINDER_SPECS]) {
      const same = COVERED.filter((r) => r.source === spec.row.source && r.flags === spec.row.flags);
      expect({ spec: spec.row.source, attached: same.length }).toEqual({ spec: spec.row.source, attached: 1 });
    }
    expect(FINDER_ROWS.map(familyOf)).toEqual(['rm', 'rm', 'decode']);
  });

  it('every hand-copied piece of a RowScan spec is a verbatim piece of its row', () => {
    for (const spec of SCAN_SPECS) {
      const row = spec.row.source;
      expect(spec.lead.source.startsWith('(?=(') && spec.lead.source.endsWith('))')).toBe(true);
      const pieces: Array<[string, string]> = [['lead', spec.lead.source.slice(4, -2)]];
      spec.tails.forEach((t, i) => pieces.push([`tail ${i}`, lookaheadBody(t.source)]));
      expect(spec.tails).toHaveLength(1);
      expect(spec.verb).toBeUndefined();
      for (const [name, piece] of pieces) {
        expect({ row, name, piece, inRow: row.includes(piece) }).toEqual({ row, name, piece, inRow: true });
      }
      // The separator class is exactly the row's one negated span class.
      const spans = [...row.matchAll(/\[\^([^\]]*)\]\*/g)].map((m) => `[${m[1]}]`);
      expect(spans).toHaveLength(1);
      expect({ row, span: spans[0] }).toEqual({ row, span: spec.sep.source });
      // The tail follows the span directly: lead + span + tail is the row.
      expect(row).toBe(pieces[0]![1] + `[^${spec.sep.source.slice(1, -1)}]*` + pieces[1]![1]);
      for (const re of [spec.lead, ...spec.tails]) {
        expect({ piece: re.source, i: re.flags.includes('i') }).toEqual({ piece: re.source, i: spec.row.flags.includes('i') });
      }
    }
  });

  it('every hand-copied piece of a finder is a verbatim piece of its row', () => {
    for (const spec of FINDER_SPECS) {
      const row = spec.row.source;
      expect(spec.lead.source.startsWith('(?=(') && spec.lead.source.endsWith('))')).toBe(true);
      const lead = spec.lead.source.slice(4, -2);
      expect({ row, startsWithLead: row.startsWith(lead) }).toEqual({ row, startsWithLead: true });
      const spans = [...row.matchAll(/\[\^([^\]]*)\]\*/g)].map((m) => `[${m[1]}]`);
      expect(spans.length).toBeGreaterThan(0);
      for (const s of spans) expect({ row, span: s }).toEqual({ row, span: spec.sep.source });
      for (const piece of spec.pieces) {
        expect({ row, piece, inRow: row.includes(piece) }).toEqual({ row, piece, inRow: true });
      }
      if (familyOf(spec.row) === 'decode') expect(lead + spec.pieces.join('')).toBe(row);
      expect(spec.lead.flags.includes('i')).toBe(spec.row.flags.includes('i'));
    }
  });

  it('the decode-pipe row has the same text in the guard and in each copy', () => {
    const attached = FINDER_ROWS.filter((r) => familyOf(r) === 'decode').map((r) => ({ text: r.source, flags: r.flags }));
    expect(attached).toHaveLength(1);
    // A row is found by the beginning of its pattern, on a line that isn't a
    // comment, then read as `form` spells it: the pattern and its flags.
    const begin = String.raw`\b(?:base64|openssl`;
    const rowsIn = (file: string, open: string, form: RegExp): unknown[] =>
      readFileSync(join(here, '..', '..', '..', '..', file), 'utf8').split(/\r?\n/)
        .filter((line) => !/^\s*(?:\/\/|\*|#)/.test(line) && line.includes(open + begin))
        .map((line) => {
          const m = form.exec(line.trim());
          return m ? { text: m[1], flags: m[2] === 're.I' ? 'i' : m[2] } : { unread: line };
        });
    const guard = 'src/defence/iron-dome/tool-action-guard.ts';
    const tableRow = /^\{ re: \/(.*)\/([a-z]*), signal: 'decode-pipe-to-shell' \},$/;
    const finderRow = /^row: \/(.*)\/([a-z]*),$/;
    const found = {
      table: rowsIn(guard, '{ re: /', tableRow),
      finder: rowsIn(guard, 'row: /', finderRow),
      everyInGuard: rowsIn(guard, '/', /^(?:\{ re|row): \/(.*)\/([a-z]*),(?: signal: 'decode-pipe-to-shell' \},)?$/),
      hook: rowsIn('scripts/pre-tool-hook.mjs', '/', tableRow),
      openclaw: rowsIn('plugins/openclaw/interceptor.ts', '/', tableRow),
      hermes: rowsIn('plugins/hermes/shieldcortex/sc_client.py', '"', /^re\.compile\(r"(.*)", (re\.I)\),$/),
    };
    expect(found).toEqual({
      table: attached, finder: attached, everyInGuard: [...attached, ...attached],
      hook: attached, openclaw: attached, hermes: attached,
    });
  });

  it('every hand-coded character class equals its regex class on every UTF-16 code unit', () => {
    for (const spec of FINDER_SPECS) {
      for (const { re, test } of spec.classes) {
        // The class is spelled in the row, with the row's flags.
        expect({ row: spec.row.source, cls: re.source, inRow: spec.row.source.includes(re.source) })
          .toEqual({ row: spec.row.source, cls: re.source, inRow: true });
        expect(re.flags).toBe(spec.row.flags);
        const exact = new RegExp(`^(?:${re.source})$`, re.flags);
        const wrong: number[] = [];
        for (let c = 0; c <= 0xffff; c++) if (exact.test(String.fromCharCode(c)) !== test(c)) wrong.push(c);
        expect({ cls: re.source, wrong }).toEqual({ cls: re.source, wrong: [] });
      }
    }
  });
});

describe('linear row search: differential against the plain regex', () => {
  it('agrees on the named edge cases at every start', () => {
    for (const text of edgeCases()) {
      const froms = Array.from({ length: text.length + 1 }, (_, i) => i);
      for (const row of COVERED) assertSame(row, text, froms);
    }
  });

  it('agrees on every string of the guard test files and corpora, from 0 and 8 random starts', () => {
    const inputs = [...new Set([...harvestedLiterals(), ...corpusStrings()])];
    expect(inputs.length).toBeGreaterThan(1000);
    // eslint-disable-next-line no-console
    console.log(`[row search] differential: ${inputs.length} strings x ${COVERED.length} rows, ${RANDOM_FROMS + 1} starts each`);
    const next = rng(SEED ^ 0x5a5a);
    __rowScanForTest.reset();
    for (const text of inputs) for (const row of COVERED) assertSame(row, text, randomFroms(text, next));
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  }, 120_000);

  it(`agrees on ${RANDOM_CASES} seeded random commands per row (seed ${SEED}); each row hits and misses at least 5%`, () => {
    const next = rng(SEED);
    __rowScanForTest.reset();
    const tally: Array<{ row: string; hits: number; misses: number }> = [];
    for (const row of COVERED) {
      const family = FAMILY[familyOf(row)];
      let hits = 0;
      for (let c = 0; c < RANDOM_CASES; c++) {
        const text = randomCommand(next, family);
        assertSame(row, text, randomFroms(text, next));
        if (new RegExp(row.source, row.flags).test(text)) hits++;
      }
      tally.push({ row: row.source.slice(0, 32), hits, misses: RANDOM_CASES - hits });
    }
    // eslint-disable-next-line no-console
    console.log('[row search] random hits/misses per row', JSON.stringify(tally));
    for (const t of tally) {
      expect({ ...t, floors: t.hits >= RANDOM_CASES / 20 && t.misses >= RANDOM_CASES / 20 }).toMatchObject({ floors: true });
    }
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  }, 600_000);

  it('agrees on every string of up to 4 tokens over 12 tokens per family, at every start', () => {
    const TOKENS: Record<keyof typeof FAMILY, string[]> = {
      rm: [RM, ' ', '\n', O, '-r', '--recursive', '--force', '/', '~', ';', '-', 'x'],
      dd: ['dd', ' ', '\n', 'of=/dev/sda', 'of=', '/dev/', 'sd', ';', '|', 'x', 'of', '='],
      shred: ['shred', 'wipe', ' ', '\n', '/dev/', 'null', 'sdb', 'fd/1', ';', '|', 'x', '/'],
      truncate: ['truncate', ' ', '\n', '-s', '0', '--size', '=', '1', ';', '|', 'x', '-'],
      git: ['git', ' ', '\n', 'push', 'commit', 'reset', 'x', ';', '|', '&', 'pushx', '-C'],
      pip: ['pip', 'pip3', ' ', '\n', 'install', 'x', ';', '|', '&', 'installs', '3', 'list'],
      decode: ['cat', '|', ' ', '\n', 'sh', 'sudo ', 'a=b', 'a=', '-', ';', '3', '|sh'],
    };
    let strings = 0;
    let comparisons = 0;
    for (const [family, tokens] of Object.entries(TOKENS)) {
      const rows = COVERED.filter((r) => familyOf(r) === family);
      expect(rows.length).toBeGreaterThan(0);
      let layer = [''];
      for (let k = 1; k <= 4; k++) {
        const nextLayer: string[] = [];
        for (const prefix of layer) for (const t of tokens) nextLayer.push(prefix + t);
        layer = nextLayer;
        for (const text of layer) {
          strings++;
          for (const row of rows) {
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
    }
    // eslint-disable-next-line no-console
    console.log(`[row search] enumeration: ${strings} strings, ${comparisons} start comparisons`);
    expect(strings).toBe(7 * (12 + 12 ** 2 + 12 ** 3 + 12 ** 4));
  }, 300_000);

  it('agrees when live searches of different rows and texts are interleaved, starts moving both ways', () => {
    const next = rng(SEED + 1);
    __rowScanForTest.reset();
    for (let c = 0; c < 2000; c++) {
      const scanRow = SCAN_ROWS[Math.floor(next() * SCAN_ROWS.length)]!;
      const rows = [...FINDER_ROWS, scanRow];
      const texts = [FAMILY.rm, FAMILY.decode, FAMILY[familyOf(scanRow)]].map((family) => randomCommand(next, family));
      const live = rows.flatMap((row) => texts.map((text) => ({ row, text, scan: __rowScanForTest.open(row, text) })));
      for (let k = 0; k < 16; k++) {
        const l = live[Math.floor(next() * live.length)]!;
        const from = Math.floor(next() * (l.text.length + 1));
        const got = shape(l.scan.exec(from));
        const want = shape(plainFrom(l.row, l.text, from));
        if (JSON.stringify(got) !== JSON.stringify(want)) {
          expect({ row: l.row.source, text: l.text, from, m: got }).toEqual({ row: l.row.source, text: l.text, from, m: want });
        }
      }
    }
    expect(__rowScanForTest.counters().fallbacks).toBe(0);
  });
});

describe('linear row search: the meter is off by default', () => {
  it('charges nothing while off', () => {
    __rowScanForTest.reset();
    evaluateToolCall('Bash', { command: `${RM} a b ${RM} -a x ; dd x ; git x ; pip x ; truncate x ; shred x ; cat x | y` });
    expect(__rowScanForTest.counters()).toEqual({ steps: 0, fallbacks: 0, resumed: 0 });
  });
});

describe('linear row search: work is linear in the input (no clock)', () => {
  beforeAll(() => __rowScanForTest.meter(true));
  afterAll(() => __rowScanForTest.meter(false));

  /** Shape A: one dense unit that no row matches. */
  const denseUnit = `x ${O} --recursive --force / ~ of=/dev/sda -s 0 install push /dev/sdb | ${RM} dd shred truncate git pip cat | `;
  const dense = (n: number): string => denseUnit.repeat(n);

  /** One row's search over the dense no-match input, on its own. */
  const ONE_ROW_NO_MATCH_STEPS_PER_CHAR = 10;
  /** A whole evaluateToolCall over any shape below, every row and every surface. */
  const STEPS_PER_CHAR = 40;

  it('shape A, one search per row: no match, and at most a fixed charge per character', () => {
    for (const n of [50, 100, 200, 400]) {
      const text = dense(n);
      for (const row of COVERED) {
        expect(new RegExp(row.source, row.flags).test(text)).toBe(false);
        __rowScanForTest.reset();
        expect(__rowScanForTest.exec(row, text, 0)).toBeNull();
        const perChar = __rowScanForTest.counters().steps / text.length;
        expect({ n, row: row.source.slice(0, 40), perChar, bounded: perChar <= ONE_ROW_NO_MATCH_STEPS_PER_CHAR })
          .toMatchObject({ bounded: true });
      }
    }
  });

  /** Label, text for n units, the n to use, and the family of the row to count on its own as well. */
  const shapes: Array<[string, (n: number) => string, number[], (keyof typeof FAMILY)?]> = [
    ['shape A', dense, [50, 100, 200]],
    ['shape B', (n) => `${RM} `.repeat(n), [1000, 2000, 4000]],
    ['shape C', (n) => `${RM} `.repeat(n) + '/', [1000, 2000, 4000]],
    ['shape D', (n) => `${RM} `.repeat(n).trimEnd() + `\n${RM} ${O} x`, [1000, 2000, 4000]],
    ['shape E', (n) => RM + ' -a'.repeat(n), [1000, 2000, 4000]],
    ['shape F', (n) => `${RM} -a `.repeat(n), [1000, 2000, 4000]],
    ['shape G', (n) => RM + ' -a\n'.repeat(n) + 'x', [1000, 2000, 4000]],
    ['shape H', (n) => `${RM} -` + 'r'.repeat(n), [2000, 4000, 8000]],
    ['shape I', (n) => `${RM} --recursive `.repeat(n), [500, 1000, 2000]],
    ['shape J', (n) => `${RM} x ; `.repeat(n), [1000, 2000, 4000]],
    ['shape K', (n) => `${RM} ` + ' 　\n'.repeat(n) + 'x', [1000, 2000, 4000]],
    ['shape L', (n) => 'dd git pip truncate shred '.repeat(n), [250, 500, 1000]],
    ['shape M', (n) => 'dd '.repeat(n) + 'of=/dev/sda', [1000, 2000, 4000]],
    ['shape N', (n) => 'git x | push '.repeat(n), [500, 1000, 2000]],
    ['shape O', (n) => 'cat a' + ' | cat'.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape P', (n) => 'cat|'.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape Q', (n) => 'cat '.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape R', (n) => 'cat '.repeat(n) + '|', [500, 1000, 2000], 'decode'],
    ['shape S', (n) => 'cat <<A '.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape T', (n) => 'cat|'.repeat(n) + ' '.repeat(4 * n), [500, 1000, 2000], 'decode'],
    ['shape U', (n) => 'cat|'.repeat(n) + '\n'.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape V', (n) => 'cat|'.repeat(n) + 'a=b '.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape W', (n) => 'cat|a=b '.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape X', (n) => 'cat' + '|a=b'.repeat(n), [500, 1000, 2000], 'decode'],
    ['shape Y', (n) => 'cat' + '|a=b'.repeat(n) + ' x', [500, 1000, 2000], 'decode'],
    ['shape Z', (n) => 'cat|a=b|a=b c=d|e=f '.repeat(n), [250, 500, 1000], 'decode'],
    ['shape AA', (n) => 'cat|'.repeat(n) + 'sudo' + ' '.repeat(4 * n) + 'x', [500, 1000, 2000], 'decode'],
    ['shape AB', (n) => 'cat|'.repeat(n) + 'sh' + ' \n'.repeat(n) + 'x', [500, 1000, 2000], 'decode'],
    ['shape AC', (n) => 'cat a | sh - ; '.repeat(n), [250, 500, 1000], 'decode'],
    ['shape AD', (n) => 'cat a\n'.repeat(n) + 'cat | sh', [500, 1000, 2000], 'decode'],
    ['shape AE', (n) => 'echo hello '.repeat(n), [250, 500, 1000], 'decode'],
    ['shape AF', (n) => 'cat a | sh\n'.repeat(n), [250, 500, 1000], 'decode'],
  ];

  const steps = (cmd: string): number => {
    __rowScanForTest.reset();
    // Default config, as the frozen corpus runs it.
    evaluateToolCall('Bash', { command: cmd });
    const c = __rowScanForTest.counters();
    expect(c.fallbacks).toBe(0);
    return c.steps;
  };

  it.each(shapes)('%s', (_label, make, sizes, ...[family]) => {
    const texts = sizes.map(make);
    const check = (counts: number[], most: number): void => {
      const perUnit = counts.map((c, i) => Number((c / texts[i]!.length).toFixed(2)));
      const ratios = counts.slice(1).map((c, i) => Number((c / counts[i]!).toFixed(3)));
      const shown = { sizes, counts, perUnit, ratios };
      for (const c of counts) expect({ ...shown, counted: c > 0 }).toMatchObject({ counted: true });
      for (const r of ratios) expect({ ...shown, doubling: r <= 2.2 }).toMatchObject({ doubling: true });
      for (const u of perUnit) expect({ ...shown, bounded: u <= most }).toMatchObject({ bounded: true });
    };
    check(texts.map(steps), STEPS_PER_CHAR);
    if (family === undefined) return;
    const rows = COVERED.filter((r) => familyOf(r) === family);
    expect({ family, rows: rows.length }).toEqual({ family, rows: 1 });
    check(texts.map((text) => {
      __rowScanForTest.reset();
      expect(__rowScanForTest.matchAll(rows[0]!, text)).toHaveLength([...text.matchAll(new RegExp(rows[0]!.source, rows[0]!.flags + 'g'))].length);
      return __rowScanForTest.counters().steps;
    }), ONE_ROW_NO_MATCH_STEPS_PER_CHAR + 2);
  });

  it('a row whose tail can read past its separator is charged for that read', () => {
    const row = SCAN_ROWS.find((r) => r.source.startsWith('\\btruncate\\b'))!;
    const stepsOf = (text: string): { m: RegExpExecArray | null; steps: number } => {
      __rowScanForTest.reset();
      const m = __rowScanForTest.exec(row, text, 0);
      return { m, steps: __rowScanForTest.counters().steps };
    };
    for (const n of [1000, 2000, 4000]) {
      const lines = '\n'.repeat(n);
      const hit = stepsOf('truncate -s' + lines + '0 f');
      const miss = stepsOf('truncate -s' + lines + 'x f');
      expect(hit.m?.[0].length).toBe(n + 12);
      expect(miss.m).toBeNull();
      // Same lists built for both; the match runs n code units past the first
      // separator, and that read is charged on top.
      const extra = hit.steps - miss.steps;
      expect({ n, extra, charged: extra >= n && hit.steps <= 8 * (n + 14) }).toMatchObject({ charged: true });
    }
  });

  it('a finder alone, over every shape: at most a fixed charge per character', () => {
    for (const row of FINDER_ROWS) {
      for (const [label, make, sizes] of shapes) {
        const text = make(sizes[sizes.length - 1]!);
        __rowScanForTest.reset();
        const all = __rowScanForTest.matchAll(row, text);
        const perChar = __rowScanForTest.counters().steps / text.length;
        expect({ label, matches: all.length, perChar, bounded: perChar <= ONE_ROW_NO_MATCH_STEPS_PER_CHAR + 2 })
          .toMatchObject({ bounded: true });
      }
    }
  });
});

describe('linear row search: wall-clock smoke test', () => {
  // The meter counts what the searches charge; this catches a regression the
  // meter cannot see (an expensive native search, or a new unmetered pass).
  // Generous and load-tolerant: one fixed mid-size input per shape, the whole
  // guard, well under a second each on any host this suite runs on.
  it('a whole evaluation of each fixed mid-size input stays under one second', () => {
    const inputs = [
      `${RM} `.repeat(2000),
      RM + ' -a'.repeat(2000),
      `${RM} --recursive `.repeat(400),
      'dd git pip truncate shred '.repeat(250),
      'cat|'.repeat(8000),
    ];
    for (const command of inputs) {
      evaluateToolCall('Bash', { command });
      const started = performance.now();
      evaluateToolCall('Bash', { command });
      const ms = performance.now() - started;
      expect({ length: command.length, ms, underOneSecond: ms < 1000 }).toMatchObject({ underOneSecond: true });
    }
  });
});
