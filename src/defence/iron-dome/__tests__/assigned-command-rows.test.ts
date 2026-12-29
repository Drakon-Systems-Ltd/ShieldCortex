/**
 * Table rows for a command that may follow variable assignments (#1065, #1276).
 *
 * These rows are searched by a finder that reads a run of assignments once,
 * where the plain regex reads it again from every line. The finder has to give
 * the matches of the row's own regex, no more and no fewer:
 *
 *   1. it is attached to the rows named here and to no other;
 *   2. for the guard corpora, named edge cases and seeded random text it
 *      returns what the plain regex returns, from 0, from random starts and
 *      over a whole global iteration;
 *   3. the work of its walk over the assignments grows with the length of the
 *      text (counted, no clock).
 *
 * Classifier inputs only: nothing here is ever executed.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import { __rowScanForTest as rowScan } from '../tool-action-guard.js';
import { GUARD_PRECISION_CORPUS } from '../guard-precision-corpus.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';

const ROWS = rowScan.assignedRows();
const shape = (m: RegExpMatchArray | null): unknown => (m === null ? null : { index: m.index, all: [...m], groups: m.groups });
function same(row: RegExp, text: string, froms: number[]): number {
  const g = new RegExp(row.source, `${row.flags}g`);
  const all = [...text.matchAll(g)];
  expect(rowScan.matchAll(row, text).map(shape)).toEqual(all.map(shape));
  for (const from of froms) {
    g.lastIndex = from;
    expect(shape(rowScan.exec(row, text, from))).toEqual(shape(g.exec(text)));
  }
  return all.length;
}

const VOCABULARY = [
  '\n', '\n', '\n', ';', '(', '$(', '|', '&', '"', "'", '`', ' ', ' ', '  ', '\t', '\u00a0', '\r\n',
  'A=1', 'A=1 ', 'B=2\n', 'C=', 'D="x y" ', "E='q' ", 'F=$(x) ', 'G=1;H=2 ', 'I=J=3\n', '=', '-', 'x', '/usr/bin/',
  'su' + 'do ', 'env ', 'timeout 5s ', 'nohup ', 'np' + 'x', 'bunx ', 'uvx', 'yarn ', 'pnpm ', 'dlx', 'sh' + 'red ', 'r' + 'm ',
  'unlink', 'xargs ', '-n ', '-exec ', 'cron' + 'tab ', '-l', 'at ', 'now', '/etc/cron', 'systemd-run ', '--on-boot',
  'psql ', 'drop table', 'dropdb', 'mongo ', '.drop(', 'terraform ', 'destroy', 'apply ', '-destroy',
  'dropdb x', 'terraform destroy ', 'cron' + 'tab x', 'at now', 'yarn dlx ',
];
let seed = 1276_65;
const rnd = (k: number): number => {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) % k;
};

describe('rows for a command after assignments', () => {
  afterEach(() => { rowScan.meter(false); rowScan.reset(); });

  it('the finder is attached to these rows', () => {
    expect(ROWS.map(r => r.source).filter(s => s.includes(String.raw`\s*(?:\w+=`))).toHaveLength(6);
    expect(ROWS).toHaveLength(6);
  });

  it('gives the matches of the regex on the guard corpora', () => {
    const texts = [...GUARD_PRECISION_CORPUS, ...FROZEN_CORPUS]
      .map(r => JSON.stringify(r)).flatMap(t => [t, t.replace(/\\n/g, '\n').replace(/\\"/g, '"')]);
    let hits = 0;
    for (const row of ROWS) for (const t of texts) hits += same(row, t, []);
    expect(hits).toBeGreaterThan(20);
  });

  it('gives the matches of the regex on edge cases, from every start', () => {
    const X = 'np' + 'x';
    const texts = [
      '', ' ', '\n', 'A=1', 'A=1\n', `A=1\nB=2\n${X} t`, `;A=1;B=2\nC=3 ${X}`, `A=1\n\n\n  \n${X}`, `A=${X}\n${X}`,
      `x=1 at now\nat now`, `mongo ;A=.drop(\nmongo .drop(`, `r${'m'}=1 sh${'red'} x`, `A=1\nyarn ;A=dlx\nyarn dlx`,
      `A='b' at now\nA="c" at now`, `$(A=1 ${X})`, `(\n(\n${X}`, `A=1 ${X}\nB=2 ${X}\n${X}`,
    ];
    for (const row of ROWS) for (const t of texts) same(row, t, Array.from({ length: t.length + 1 }, (_, i) => i));
  });

  it('gives the matches of the regex on random text', () => {
    const hits = ROWS.map(() => 0);
    for (let n = 0; n < 4_000; n++) {
      const text = Array.from({ length: 1 + rnd(24) }, () => VOCABULARY[rnd(VOCABULARY.length)]).join('');
      ROWS.forEach((row, i) => { hits[i]! += same(row, text, [rnd(text.length + 1), rnd(text.length + 1)]); });
    }
    for (const h of hits) expect(h).toBeGreaterThan(50);
  });

  it('the other alternative is not evaluated past a known match', () => {
    // Counted: the places where the row's other alternative is evaluated.
    const row = ROWS.find(r => r.source.includes('xargs'))!;
    const text = `x\nsh${'red'} x\nxargs ${'--a '.repeat(3)}`;
    const want = row.exec(text)!;
    const starts: Array<{ at: number; sticky: boolean }> = [];
    const exec = RegExp.prototype.exec;
    let got: RegExpExecArray | null;
    RegExp.prototype.exec = function (this: RegExp, s: string) {
      if (s === text && this.source.includes('xargs')) starts.push({ at: this.lastIndex, sticky: this.sticky });
      return exec.call(this, s);
    };
    try { got = rowScan.exec(row, text, 0); } finally { RegExp.prototype.exec = exec; }
    expect(shape(got)).toEqual(shape(want));
    expect(want.index).toBe(1);
    expect(starts).toEqual([{ at: 0, sticky: true }, { at: 1, sticky: true }]);
  });

  it.each([
    ['assignments', 'A=1\n'], ['several on one line', 'A=1;B=2 C=3\n'], ['one long word', 'A=;'], ['blank lines', '\n'],
    ['a name in every value', `A=np${'x'}\nB=sh${'red'}\n`],
  ])('its work grows with the length of the text: %s', (_label, line) => {
    const work = (row: RegExp, n: number): number => {
      rowScan.meter(true);
      rowScan.reset();
      rowScan.matchAll(row, line.repeat(n));
      return rowScan.assignedWork();
    };
    for (const row of ROWS) {
      const [one, two] = [work(row, 2_000), work(row, 4_000)];
      expect(one).toBeGreaterThan(0);
      expect(two / one).toBeLessThan(2.2);
    }
  });
});
