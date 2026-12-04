/**
 * #1065 Phase 1 — production word parity, MEASUREMENT ONLY.
 *
 * For every frozen-corpus fixture whose ADR-002 decision is LOG (the benign
 * rows), compare the live guard's statement tokeniser with the words of the
 * new command model's comparison view, statement by statement.
 *
 * Rules (agreed with the gate owner, 4 Dec 2026):
 *   - Inputs come ONLY from fixtures already committed in the corpus. No row
 *     is typed here.
 *   - Output names fixture ids and verdicts only, never the command text.
 *   - Fail closed: a LOG fixture with no readable command fails the suite; it
 *     is never skipped.
 *   - Nothing here changes guard behaviour. It asserts only on readability;
 *     match / mismatch / unresolved are reported, not asserted, because the
 *     parity gap is what Phase 1 still has to close.
 *
 * Set ADR002_PARITY_REPORT=1 to print one JSON line per fixture plus a summary.
 */
import { describe, expect, it } from '@jest/globals';
import { extractCommand, splitCommandStatements, tokeniseStatement } from '../tool-action-guard.js';
import { comparisonView } from '../command-model/normalise.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';
import type { FrozenFixture } from './fixtures/adr002/types.js';

const REPORT = process.env.ADR002_PARITY_REPORT === '1';

type Verdict = 'match' | 'mismatch' | 'unresolved';

function benignRows(): FrozenFixture[] {
  return FROZEN_CORPUS.filter((f) => f.adr === 'LOG' && f.class !== 'note' && !f.build);
}

function readCommand(f: FrozenFixture): string {
  if (!f.args) throw new Error(`fixture ${f.id}: no args (unreadable)`);
  const cmd = extractCommand(f.args);
  if (typeof cmd !== 'string' || cmd.trim() === '') throw new Error(`fixture ${f.id}: no command (unreadable)`);
  return cmd;
}

function compare(cmd: string): { verdict: Verdict; statements: number; reason?: string } {
  const stmts = splitCommandStatements(cmd).filter((s) => s.trim() !== '');
  let verdict: Verdict = 'match';
  for (const stmt of stmts) {
    const old = tokeniseStatement(stmt);
    const view = comparisonView(stmt);
    if (view.kind !== 'view') return { verdict: 'unresolved', statements: stmts.length, reason: view.reason };
    const neu = view.words.map((w) => w.text);
    const same = old.length === neu.length && old.every((t, i) => t === neu[i]);
    if (!same) verdict = 'mismatch';
  }
  return { verdict, statements: stmts.length };
}

describe('#1065 Phase 1 word parity (benign corpus rows, measurement only)', () => {
  const rows = benignRows();

  it('has benign rows to measure', () => {
    expect(rows.length).toBeGreaterThan(0);
  });

  const tally: Record<Verdict, number> = { match: 0, mismatch: 0, unresolved: 0 };

  for (const f of rows) {
    it(`${f.id}: command is readable and comparable`, () => {
      const cmd = readCommand(f); // throws = fail closed
      const r = compare(cmd);
      tally[r.verdict]++;
      if (REPORT) {
        // ids and verdicts only, never row text
        console.log(JSON.stringify({ id: f.id, issue: f.issue, verdict: r.verdict, statements: r.statements, reason: r.reason ?? null }));
      }
      expect(['match', 'mismatch', 'unresolved']).toContain(r.verdict);
    });
  }

  it('summary', () => {
    if (REPORT) console.log(JSON.stringify({ summary: true, rows: rows.length, ...tally }));
    expect(tally.match + tally.mismatch + tally.unresolved).toBe(rows.length);
  });
});
