/**
 * #1065 Phase 1 — production word parity, MEASUREMENT ONLY.
 *
 * For every frozen-corpus fixture whose ADR-002 decision is LOG (the LOG
 * rows; several are must-log miss rows, not harmless ones), compare the live
 * guard's statement tokeniser with the words of the new command model's
 * comparison view, statement by statement.
 *
 * Rules (agreed with the gate owner, 4 Dec 2026):
 *   - Inputs come ONLY from fixtures already committed in the corpus. No row
 *     is typed here.
 *   - Output names fixture ids, verdicts and fixed error codes only, never
 *     the command text.
 *   - Fail closed: a LOG row that is not provably non-shell and has no
 *     readable command fails every parity test, including a `-t` filtered
 *     run. It is never skipped.
 *   - Nothing here changes guard verdicts or logic. It asserts only on
 *     readability; match / mismatch / unresolved are reported, not asserted,
 *     because the parity gap is what Phase 1 still has to close.
 *
 * The summary line (counts and ids only) always prints as
 * `ADR002_PARITY_SUMMARY`. Set ADR002_PARITY_REPORT=1 to also print one JSON
 * line per fixture.
 */
import { beforeAll, describe, expect, it } from '@jest/globals';
import { classifyFamily, extractCommand, splitCommandStatements, tokeniseStatement } from '../tool-action-guard.js';
import { COMMAND_KEYS } from '../tool-input-schema.js';
import { comparisonView } from '../command-model/normalise.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';
import type { FrozenFixture } from './fixtures/adr002/types.js';

const REPORT = process.env.ADR002_PARITY_REPORT === '1';

type Verdict = 'match' | 'mismatch' | 'unresolved';
type Result = { verdict: Verdict; statements: number; reason?: string };

/** Fixed error codes. Messages carry a code and the fixture id, nothing else. */
type ErrorCode =
  | 'E_NO_TOOL'          // tool missing or not a string
  | 'E_NO_ARGS'          // args missing or not a plain object
  | 'E_BAD_COMMAND'      // a command key is present with a blank or non-string value
  | 'E_NO_COMMAND'       // exec-family row with no command key at all
  | 'E_UNKNOWN_FAMILY'   // tool family is neither exec nor a known non-exec family
  | 'E_MISTAGGED'        // non-exec row with a command key that is not on EXPECTED_MISREAD
  | 'E_COMPARE';         // the tokeniser or comparison view threw while measuring the row

class RowError extends Error {
  constructor(readonly code: ErrorCode, readonly id: string) {
    super(`${code} ${id}`);
  }
}

const logFixtures = FROZEN_CORPUS.filter((f) => f.adr === 'LOG');
/** Rows excluded by construction, named in the summary so nothing leaves silently. */
const buildIds = logFixtures.filter((f) => f.build).map((f) => f.id);
const noteIds = logFixtures.filter((f) => !f.build && f.class === 'note').map((f) => f.id);
const logRows = logFixtures.filter((f) => !f.build && f.class !== 'note');

const NON_EXEC_FAMILIES = new Set(['read', 'write', 'delete', 'network', 'git', 'memory']);

/**
 * The only non-exec rows allowed to carry a command key. The guard reads that
 * key as a command today, so these are measured as `misread`. Any other
 * non-exec row with a command key fails with E_MISTAGGED, so a wrongly tagged
 * fixture cannot be measured quietly: each new entry is a deliberate edit here.
 * The list is exact: `beforeAll` fails every test, filtered runs included, when
 * an entry is stale or unused.
 */
const EXPECTED_MISREAD: readonly string[] = ['629/apply-patch-log-git-prose'];

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
}

/** Command keys PRESENT on the args, regardless of their value. */
function presentCommandKeys(args: Record<string, unknown>): string[] {
  return COMMAND_KEYS.filter((k) => Object.prototype.hasOwnProperty.call(args, k));
}

/**
 * A row is out of scope ONLY when it is positively non-shell: a string tool in
 * a known non-exec family, args a plain object, and no command key present at
 * all (key presence, not value). Anything else is measured or fails.
 *
 * A non-exec row that carries a command key is measured, not failed: the guard
 * reads that key as a command today (an `input` patch body, for example), so the
 * old tokeniser runs on it and parity must cover it. Only rows listed in
 * EXPECTED_MISREAD may do this; any other fails with E_MISTAGGED. They are
 * named in the summary as `misread`, and the summary asserts the list exactly.
 */
function classify(f: FrozenFixture): { kind: 'nonShell' } | { kind: 'shell'; cmd: string; misread: boolean } {
  if (typeof f.tool !== 'string' || f.tool === '') throw new RowError('E_NO_TOOL', f.id);
  if (!isPlainObject(f.args)) throw new RowError('E_NO_ARGS', f.id);
  const family = classifyFamily(f.tool);
  const keys = presentCommandKeys(f.args);
  for (const k of keys) {
    const v = f.args[k];
    if (typeof v !== 'string' || v.trim() === '') throw new RowError('E_BAD_COMMAND', f.id);
  }
  const misread = NON_EXEC_FAMILIES.has(family);
  if (misread && keys.length === 0) return { kind: 'nonShell' };
  if (misread && !EXPECTED_MISREAD.includes(f.id)) throw new RowError('E_MISTAGGED', f.id);
  if (!misread && family !== 'exec') throw new RowError('E_UNKNOWN_FAMILY', f.id);
  if (keys.length === 0) throw new RowError('E_NO_COMMAND', f.id);
  const cmd = extractCommand(f.args);
  if (cmd.trim() === '') throw new RowError('E_BAD_COMMAND', f.id);
  return { kind: 'shell', cmd, misread };
}

function compare(cmd: string): Result {
  const stmts = splitCommandStatements(cmd).filter((s) => s.trim() !== '');
  if (stmts.length === 0) return { verdict: 'unresolved', statements: 0, reason: 'no-statements' };
  let verdict: Verdict = 'match';
  for (const stmt of stmts) {
    const old = tokeniseStatement(stmt);
    const view = comparisonView(stmt);
    // Unresolved takes precedence: it can hide a mismatch in an earlier statement.
    if (view.kind !== 'view') return { verdict: 'unresolved', statements: stmts.length, reason: view.reason };
    const neu = view.words.map((w) => w.text);
    const same = old.length === neu.length && old.every((t, i) => t === neu[i]);
    if (!same) verdict = 'mismatch';
  }
  return { verdict, statements: stmts.length };
}

/** Scope-rule self-check on synthetic shapes. No command text: only blank,
 *  non-string, absent or one-letter command values, so it cannot carry a payload. */
describe('#1065 parity scope rules (synthetic shapes, no command text)', () => {
  const row = (tool: unknown, args: unknown, id = 'synthetic'): FrozenFixture => ({ id, tool, args } as unknown as FrozenFixture);
  const code = (f: FrozenFixture): string => {
    try { return classify(f).kind; } catch (e) { return (e as RowError).code; }
  };
  it('positively non-shell only when no command key is present', () => {
    expect(code(row('Read', { file_path: 'x' }))).toBe('nonShell');
  });
  it('a non-exec row with a command key is measured only when listed in EXPECTED_MISREAD', () => {
    expect(code(row('apply_patch', { input: 'x' }, EXPECTED_MISREAD[0]))).toBe('shell');
  });
  it('an unlisted non-exec row with a command key fails as mistagged', () => {
    expect(code(row('Read', { command: 'x' }))).toBe('E_MISTAGGED');
    expect(code(row('Write', { input: 'x' }))).toBe('E_MISTAGGED');
  });
  it('a present command key with a blank or non-string value fails', () => {
    expect(code(row('Read', { command: '  ' }))).toBe('E_BAD_COMMAND');
    expect(code(row('Read', { command: 42 }))).toBe('E_BAD_COMMAND');
    expect(code(row('Bash', { command: '' }))).toBe('E_BAD_COMMAND');
    expect(code(row('Read', { command: null }))).toBe('E_BAD_COMMAND');
    expect(code(row('Read', { command: undefined }))).toBe('E_BAD_COMMAND');
    expect(code(row('Read', { command: {} }))).toBe('E_BAD_COMMAND');
    // alias command keys count the same as `command`
    expect(code(row('Read', { cmd: '' }))).toBe('E_BAD_COMMAND');
    expect(code(row('Read', { input: {} }))).toBe('E_BAD_COMMAND');
  });
  it('args that are not a plain object fail', () => {
    expect(code(row('Read', null))).toBe('E_NO_ARGS');
    expect(code(row('Read', []))).toBe('E_NO_ARGS');
    expect(code(row('Read', 's'))).toBe('E_NO_ARGS');
  });
  it('missing args, missing tool, unknown family and no command key fail', () => {
    expect(code(row('Read', undefined))).toBe('E_NO_ARGS');
    expect(code(row(undefined, {}))).toBe('E_NO_TOOL');
    expect(code(row('Zzqqv', {}))).toBe('E_UNKNOWN_FAMILY');
    expect(code(row('Bash', {}))).toBe('E_NO_COMMAND');
  });
  it('a command with no statements is unresolved, not a vacuous match', () => {
    expect(compare(' ; ').verdict).toBe('unresolved');
  });
});

describe('#1065 Phase 1 word parity (LOG corpus rows, measurement only)', () => {
  // Classified once at collection so every row is either measured, named as
  // non-shell, or recorded as an error. No row can leave the denominator.
  const results = new Map<string, Result | { error: string }>();
  const nonShellIds: string[] = [];
  const misreadIds: string[] = [];
  const measured: FrozenFixture[] = [];
  for (const f of logRows) {
    try {
      const c = classify(f);
      if (c.kind === 'nonShell') nonShellIds.push(f.id);
      else {
        measured.push(f);
        if (c.misread) misreadIds.push(f.id);
      }
    } catch (e) {
      measured.push(f);
      results.set(f.id, { error: e instanceof RowError ? e.message : `E_INTERNAL ${f.id}` });
    }
  }

  const errorIds = (): string[] => [...results.values()].filter((r): r is { error: string } => 'error' in r).map((r) => r.error);

  beforeAll(() => {
    for (const f of measured) {
      if (results.has(f.id)) continue;
      try {
        const c = classify(f);
        if (c.kind === 'shell') results.set(f.id, compare(c.cmd));
      } catch {
        // Never forward the callee's message or stack: a code and the id only.
        results.set(f.id, { error: `E_COMPARE ${f.id}` });
      }
    }
    // Fail closed for every test, so a `-t` run that selects one passing row
    // still fails when any other row is unreadable.
    const errs = errorIds();
    if (errs.length > 0) throw new Error(`unreadable LOG rows: ${errs.join(', ')}`);
    if (results.size !== measured.length) throw new Error(`measured ${results.size} of ${measured.length} rows`);
    // EXPECTED_MISREAD is exact in both directions, here too, so a filtered run
    // holds it: an unlisted misread already failed above as E_MISTAGGED, and a
    // stale or unused entry fails here. Ids only in the message.
    const misread = [...misreadIds].sort();
    const expected = [...EXPECTED_MISREAD].sort();
    if (JSON.stringify(misread) !== JSON.stringify(expected)) {
      throw new Error(`EXPECTED_MISREAD mismatch: measured [${misread.join(', ')}], listed [${expected.join(', ')}]`);
    }
  });

  it('has LOG rows to measure', () => {
    expect(measured.length).toBeGreaterThan(0);
  });

  for (const f of measured) {
    it(`${f.id}: command is readable and comparable`, () => {
      expect(errorIds()).toEqual([]);
      expect(results.size).toBe(measured.length);
      const r = results.get(f.id);
      if (!r || 'error' in r) throw new Error(r ? r.error : `E_NOT_MEASURED ${f.id}`); // fail closed
      if (REPORT) {
        // ids, verdicts and enum reasons only, never row text
        console.log(JSON.stringify({ id: f.id, issue: f.issue, verdict: r.verdict, statements: r.statements, reason: r.reason ?? null }));
      }
      expect(['match', 'mismatch', 'unresolved']).toContain(r.verdict);
    });
  }

  it('summary', () => {
    const tally: Record<Verdict | 'unreadable', number> = { match: 0, mismatch: 0, unresolved: 0, unreadable: 0 };
    for (const r of results.values()) tally['error' in r ? 'unreadable' : r.verdict]++;
    // Counts and ids only, always printed so the default CI log carries the tally.
    console.log(`ADR002_PARITY_SUMMARY ${JSON.stringify({
      logRows: logRows.length, shellRows: measured.length, ...tally,
      nonShell: nonShellIds.length, nonShellIds, misread: misreadIds.length, misreadIds, buildIds, noteIds,
    })}`);
    expect(tally.unreadable).toBe(0);
    expect(results.size).toBe(measured.length);
    expect([...misreadIds].sort()).toEqual([...EXPECTED_MISREAD].sort());
  });
});
