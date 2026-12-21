#!/usr/bin/env node
/**
 * Report only: the evaluation cost of each single-line Action Guard table row
 * (CATASTROPHIC, DANGEROUS, SENSITIVE, GUARD_STATE_RELATIVE_RULES) on
 * generated inputs up to the 32 KB span-classification cap. Not part of any
 * test suite, and the numbers depend on the host and its load.
 *
 *   npm run build:ts
 *   node scripts/guard-row-cost-report.mjs [--top N] [--budget-ms MS] [--only SIGNAL]
 *
 * For each row it times generated inputs of about 1 KB, keeps the costliest
 * few, then doubles their length up to 32 KB. A row stops growing once one
 * timing passes the budget; its 32 KB figure is then extrapolated from its
 * last two timings (marked `~`). A row the guard evaluates through a linear
 * scan (a RowScan or a row finder in tool-action-guard.ts) is timed through
 * that scan, as the guard runs it; every other row is timed as a plain regex
 * search.
 *
 * Inputs are classifier data only. Nothing is executed.
 */
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const repo = join(dirname(fileURLToPath(import.meta.url)), '..');
const args = process.argv.slice(2);
const opt = (name, fallback) => {
  const i = args.indexOf(name);
  return i >= 0 && i + 1 < args.length ? args[i + 1] : fallback;
};
const TOP = Number(opt('--top', '25'));
const BUDGET_MS = Number(opt('--budget-ms', '4000'));
const ONLY = opt('--only', null);
const CAP = 32_768;
const SCREEN_BYTES = 1024;
const KEEP = 3;

const guard = await import(pathToFileURL(join(repo, 'dist', 'defence', 'iron-dome', 'tool-action-guard.js')).href);
const scanHook = guard.__rowScanForTest;
const linearRows = [...(scanHook?.rows() ?? []), ...(scanHook?.finderRows?.() ?? [])];
const scanned = new Map(linearRows.map((r) => [`${r.flags}:${r.source}`, r]));

// Rows: one `{ re: /…/flags, signal: '…' … }` literal per physical line.
const lines = readFileSync(join(repo, 'src', 'defence', 'iron-dome', 'tool-action-guard.ts'), 'utf8').split('\n');
const rows = [];
let table = null;
lines.forEach((line, i) => {
  const open = line.match(/^const (CATASTROPHIC|DANGEROUS|SENSITIVE|GUARD_STATE_RELATIVE_RULES)\b/);
  if (open) table = open[1];
  if (table && line.startsWith('];')) table = null;
  if (!table) return;
  const m = line.match(/^\s*\{ re: \/(.*)\/([a-z]*), signal: '([^']+)'/);
  if (!m) return;
  let re;
  try { re = new RegExp(m[1], m[2]); } catch { return; }
  if (ONLY && m[3] !== ONLY) return;
  const viaScan = scanned.get(`${re.flags}:${re.source}`);
  rows.push({ table, line: i + 1, signal: m[3], re, viaScan });
});

const now = () => Number(process.hrtime.bigint()) / 1e6;
function timeOnce(row, text) {
  const t0 = now();
  if (row.viaScan) scanHook.exec(row.viaScan, text, 0);
  else { row.re.lastIndex = 0; row.re.exec(text); }
  return now() - t0;
}
function time(row, text) {
  const first = timeOnce(row, text);
  return first > 50 ? first : Math.min(first, timeOnce(row, text));
}

const GENERIC = ['a', 'x', '-', '-a', '-r', '--', 'x=1', '$V', '"q"', "'q'", '>', '<', '2>&1', '|', '&', ';', '(', ')',
  '$(', '`', '{', '}', '\\', '#', '=', ':', '/', '~', '.', '*', 'sudo', 'env', 'echo', 'bash', 'sh', 'eval', 'exec'];
const SEPS = [' ', '', '\n', '\t', ' | ', ' ; '];
function words(re) {
  const found = re.source.replace(/\\[a-zA-Z]/g, ' ').match(/[a-z][a-z0-9_-]+/gi) ?? [];
  return [...new Set([...GENERIC, ...found])];
}
function build(shape, bytes) {
  const unit = shape.tok + shape.sep;
  const reps = Math.ceil(Math.max(0, bytes - shape.pre.length) / Math.max(1, unit.length));
  return (shape.pre + unit.repeat(reps)).slice(0, bytes);
}

const results = [];
for (const row of rows) {
  const lead = (row.re.source.replace(/\\[a-zA-Z]/g, ' ').match(/[a-z][a-z0-9_-]+/i) ?? [''])[0];
  const prefixes = lead ? ['', lead + ' '] : [''];
  const screened = [];
  screen: for (const pre of prefixes) {
    for (const tok of words(row.re)) {
      for (const sep of SEPS) {
        const shape = { pre, tok, sep };
        const ms = time(row, build(shape, SCREEN_BYTES));
        screened.push({ shape, ms });
        if (ms > BUDGET_MS) break screen;
      }
    }
  }
  screened.sort((a, b) => b.ms - a.ms);
  let worst = null;
  for (const { shape, ms } of screened.slice(0, KEEP)) {
    const points = [[SCREEN_BYTES, ms]];
    for (let bytes = SCREEN_BYTES * 2; bytes <= CAP && points.at(-1)[1] <= BUDGET_MS; bytes *= 2) {
      points.push([bytes, time(row, build(shape, bytes))]);
    }
    const [b1, t1] = points.at(-1);
    const [, t0] = points.length > 1 ? points.at(-2) : [b1, t1];
    const growth = points.length > 1 ? t1 / Math.max(t0, 0.05) : 1;
    const at32 = b1 === CAP ? t1 : t1 * growth ** Math.log2(CAP / b1);
    const entry = { ms1k: ms, bytes: b1, ms: t1, growth, at32, measured32: b1 === CAP };
    if (!worst || entry.at32 > worst.at32) worst = entry;
  }
  results.push({ ...row, ...worst });
  process.stderr.write('.');
}
process.stderr.write('\n');

results.sort((a, b) => b.at32 - a.at32);
const fmt = (ms) => (ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${ms.toFixed(1)} ms`);
console.log(`rows: ${rows.length} single-line (${[...new Set(rows.map((r) => r.table))].join(', ')}); `
  + `linear scan: ${rows.filter((r) => r.viaScan).length}; budget ${BUDGET_MS} ms; node ${process.version}`);
console.log(['table', 'line', 'signal', 'scan', '@1KB', 'largest measured', 'x/doubling', '@32KB'].join('\t'));
for (const r of results.slice(0, TOP)) {
  console.log([
    r.table, r.line, r.signal, r.viaScan ? 'yes' : '-',
    fmt(r.ms1k), `${fmt(r.ms)} @${(r.bytes / 1024).toFixed(0)}KB`, r.growth.toFixed(2),
    (r.measured32 ? '' : '~') + fmt(r.at32),
  ].join('\t'));
}
