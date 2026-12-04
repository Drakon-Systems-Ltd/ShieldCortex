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
 * The summary line (counts only) always prints as `ADR002_PARITY_SUMMARY`.
 * Set ADR002_PARITY_REPORT=1 to also print one JSON line per fixture.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { classifyFamily, extractCommand, splitCommandStatements, tokeniseStatement } from '../tool-action-guard.js';
import { comparisonView } from '../command-model/normalise.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';
import type { FrozenFixture } from './fixtures/adr002/types.js';

const REPORT = process.env.ADR002_PARITY_REPORT === '1';

type Verdict = 'match' | 'mismatch' | 'unresolved';

function benignRows(): FrozenFixture[] {
  return FROZEN_CORPUS.filter((f) => f.adr === 'LOG' && f.class !== 'note' && !f.build);
}

/** Word parity only applies to shell commands. A benign row is out of scope
 *  ONLY when it names a tool whose family is a known non-exec family and its
 *  args carry no command. Everything else is measured, so a missing tool, an
 *  unknown family or a mis-tagged row fails the suite instead of quietly
 *  leaving the denominator. */
const NON_EXEC_FAMILIES = new Set(['read', 'write', 'delete', 'network', 'git', 'memory']);

function hasCommand(f: FrozenFixture): boolean {
  if (!f.args) return false;
  const cmd = extractCommand(f.args);
  return typeof cmd === 'string' && cmd.trim() !== '';
}

function isOutOfScope(f: FrozenFixture): boolean {
  return typeof f.tool === 'string' && NON_EXEC_FAMILIES.has(classifyFamily(f.tool)) && !hasCommand(f);
}

function scopeError(f: FrozenFixture): string | null {
  if (typeof f.tool !== 'string') return `fixture ${f.id}: no tool (unreadable)`;
  const family = classifyFamily(f.tool);
  if (family !== 'exec') return `fixture ${f.id}: tool family '${family}' is neither exec nor a known non-exec family without a command (mis-tagged)`;
  return null;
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
  const all = benignRows();
  const rows = all.filter((f) => !isOutOfScope(f));
  const outOfScope = all.filter(isOutOfScope).map((f) => f.id);

  it('has benign rows to measure', () => {
    expect(rows.length).toBeGreaterThan(0);
  });

  // Computed once up front so a `-t` filtered run still has every result.
  const results = new Map<string, { verdict: Verdict; statements: number; reason?: string } | { error: string }>();
  beforeAll(() => {
    for (const f of rows) {
      try {
        const bad = scopeError(f);
        if (bad) throw new Error(bad);
        results.set(f.id, compare(readCommand(f)));
      } catch (e) {
        results.set(f.id, { error: (e as Error).message });
      }
    }
  });

  for (const f of rows) {
    it(`${f.id}: command is readable and comparable`, () => {
      const r = results.get(f.id);
      if (!r || 'error' in r) throw new Error(r ? r.error : `fixture ${f.id}: not measured`); // fail closed
      if (REPORT) {
        // ids and verdicts only, never row text
        console.log(JSON.stringify({ id: f.id, issue: f.issue, verdict: r.verdict, statements: r.statements, reason: r.reason ?? null }));
      }
      expect(['match', 'mismatch', 'unresolved']).toContain(r.verdict);
    });
  }

  it('summary', () => {
    const tally: Record<Verdict | 'unreadable', number> = { match: 0, mismatch: 0, unresolved: 0, unreadable: 0 };
    for (const r of results.values()) tally['error' in r ? 'unreadable' : r.verdict]++;
    // Counts only, always printed so the default CI log carries the tally.
    console.log(`ADR002_PARITY_SUMMARY ${JSON.stringify({ benign: all.length, shellRows: rows.length, ...tally, nonShell: outOfScope.length, nonShellIds: outOfScope })}`);
    expect(tally.unreadable).toBe(0);
    expect(results.size).toBe(rows.length);
  });
});
