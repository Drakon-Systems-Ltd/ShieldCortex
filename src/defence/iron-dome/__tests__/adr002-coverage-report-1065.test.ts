/**
 * #1065 Phase 1, stage E2 — corpus coverage report, MEASUREMENT ONLY.
 *
 * One CI-readable account of what the inert command model can be compared with
 * over the whole ADR-002 frozen corpus. It prints one line,
 * `ADR002_COVERAGE_SUMMARY {json}`: counts and class labels, nothing else.
 *
 * WHAT IT COMPARES. Two separate comparisons, each a full partition of the
 * committed fixtures (`compared + unresolved + notCompared = rows`, plus
 * `unreadable`, which must be 0):
 *
 *   words    the live statement tokeniser against the comparison-view words,
 *            one statement at a time, for every fixture whose call carries a
 *            command key, whatever its decision. Same row rule as
 *            `adr002-word-parity-1065.test.ts`: one statement without a view
 *            makes the row unresolved, else one differing statement makes it a
 *            mismatch. `LOG` and `notLog` split it by the row's decision.
 *   effects  the effect record of `command-model/effects.ts` against the
 *            fixture's `effects` list. The model offers one effect kind today,
 *            so only a row where it records an effect can be compared: `match`
 *            when the corpus lists the kind it maps to (`CORPUS_KIND`),
 *            `mismatch` when it does not.
 *
 * A fixture counts as `compared` when at least one of the two reached a match
 * or a mismatch; `comparedBy` says which. Every other fixture has exactly one
 * reason in `notComparedByReason`: its word class (`words-unresolved:<reason>`,
 * or why there were no words to compare). So the top-level `notCompared` holds
 * the rows whose words are unresolved; a section's own `notCompared` does not,
 * because each section counts `unresolved` separately.
 *
 * WHAT IT DOES NOT SHOW.
 *   - No decision and no target is compared. The model's record has neither
 *     (`recordFields` and `effectFields` list what it does have), and none is
 *     derived for it here. `byDecision` counts model outcomes beside the
 *     corpus decision; it scores nothing. A model `unresolved` is not the
 *     corpus decision `UNRESOLVED`.
 *   - `no-effect-recorded` is not agreement that a call has no effect, and not
 *     a disagreement either. The mapper's header says such a record is no
 *     proof of absence. The class is split by whether the corpus lists the
 *     mapped kind, so a reader can see the size of each part.
 *   - An effects `match` covers the recorded kind only, not the other kinds or
 *     the targets the corpus lists for the row.
 *   - The corpus states no expected words or statements, so the word comparison
 *     is live tokeniser against model. A match says they agree, not that either
 *     is right. It uses the live splitter's statements; the model has no
 *     parser, so statement boundaries are not compared.
 *   - Words come from the command key only, not from stub files. Text inside a
 *     quoted argument is not read as a command of its own, but the live splitter
 *     ignores quotes, so it can cut such text into statements.
 *   - The word mismatch count is a floor: unresolved takes precedence. Rows it
 *     hides are counted in `unresolvedAlsoDiffering`, and a statement with no
 *     view can still hide a difference that nothing here can count.
 *   - No Guard verdict is read and none is judged.
 *
 * REASON CLASSES, AND WHICH CANNOT BE TOLD APART.
 *   - A word mismatch is explained by re-rendering the model's words with the
 *     live tokeniser's reading of one feature at a time, and taking the
 *     smallest set of features that gives the live words exactly. If two sets
 *     of that size both do, the class is `cannot-tell-apart(a|b)`; if none
 *     does, it is `unexplained`; a row whose statements differ for different
 *     reasons is `several-classes`.
 *     The labels name what the live tokeniser does and the model does not:
 *       redirect-operator-kept              the operator stays in the word list,
 *                                           alone or joined to a word
 *       characters-not-normalised           no compatibility form is taken and no
 *                                           ignorable character is removed
 *       empty-word-dropped                  an empty quoted word is left out
 *       backslash-dropped-in-double-quotes  also where the shell keeps it
 *     The live splitter also cuts at `&` and `|`, so a redirect form holding one
 *     reaches the model already cut and is counted under the first label. It
 *     cannot be told apart there from a plain redirect by the class alone.
 *   - An unresolved row carries the class of its FIRST statement without a
 *     view. The model gives one reason per statement, so any others in it are
 *     not visible. Rows whose statements give more than one class are counted in
 *     `unresolvedWithSeveralClasses`.
 *   - The word reasons are the model's own (`ast.ts` and `normalise.ts` define
 *     them), except `no-statements`. This report adds a suffix to three of them.
 *     For `expansion` and `compound-grammar` it names the character or word at
 *     the position the model reports, not what the author meant by it: `dollar`,
 *     `glob-character`, `tilde`, `hash-at-word-start`, `brace`, `redirect-form`,
 *     `reserved-word`, `append-assignment`. A `#` may be at a word start merely
 *     because the splitter cut there (it also cuts at a carriage return).
 *   - For `unterminated-quote` the suffix says what the model does with the
 *     whole, uncut command:
 *       closed-in-whole-command         it reads it all, so the splitter's cut
 *                                       opened the quote
 *       whole-command-also-unterminated it stops for the same reason
 *       whole-command-stops-at-<reason> it stops for another reason. Whether the
 *                                       quote was cut or is truly open cannot be
 *                                       told apart by this report
 *       backslash-at-statement-end      no quote: a backslash is the last
 *                                       character the splitter left
 *   - The splitter turns `(`, `)`, a backtick and `$(` into statement breaks
 *     before the model sees them. Unless `whole-command-stops-at-` names one, a
 *     row holding one is counted under what its pieces give, and is not marked.
 *   - The effect record gives a reason and no position, and this report does not
 *     re-lex to split it. What `wrapper` and `indirection` fold cannot be told
 *     apart from the record.
 *
 * WHAT IS ASSERTED. That every committed fixture is in exactly one class of
 * each partition, that the sums hold, and that every row was readable. Match,
 * mismatch and unresolved are reported, never asserted, and no total is fixed,
 * so a grown corpus does not break this file.
 *
 * Set ADR002_COVERAGE_REPORT=1 to also print one JSON line per fixture (id and
 * classes only).
 */
import { readdirSync } from 'node:fs';
import { describe, expect, it } from '@jest/globals';
import { classifyFamily, extractCommand, splitCommandStatements, tokeniseStatement } from '../tool-action-guard.js';
import { COMMAND_KEYS } from '../tool-input-schema.js';
import { shadowEffectsForCommand } from '../command-model/effects.js';
import type { ShadowEffectKind } from '../command-model/effects.js';
import { lex } from '../command-model/lexer.js';
import { comparisonView } from '../command-model/normalise.js';
import type { ComparisonWord, ViewUnresolved } from '../command-model/normalise.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';
import type { EffectKind, FrozenFixture } from './fixtures/adr002/types.js';

const REPORT = process.env.ADR002_COVERAGE_REPORT === '1';

/** One comparison's answer for one fixture. `reason` is a label, never row text. */
interface Outcome { verdict: 'match' | 'mismatch' | 'unresolved' | 'not-compared' | 'unreadable'; reason: string }
interface WordOutcome extends Outcome { alsoDiffering?: boolean; severalClasses?: boolean }
interface Row { f: FrozenFixture; words: WordOutcome; effects: Outcome; modelOutcome: string }

// ── Which fixtures offer something to compare ────────────────────────────────

type Call = { kind: 'none'; reason: string } | { kind: 'unreadable'; reason: string } | { kind: 'command'; cmd: string; exec: boolean };

/** Fail closed: a call that should have a readable command and has none is `unreadable`, not skipped. */
function callOf(f: FrozenFixture): Call {
  if (f.build) return { kind: 'none', reason: 'call-built-from-a-size' };
  if (f.status === 'note') return { kind: 'none', reason: 'note-without-a-call' };
  if (typeof f.tool !== 'string' || f.tool === '') return { kind: 'unreadable', reason: 'E_NO_TOOL' };
  const args: unknown = f.args;
  if (typeof args !== 'object' || args === null || Array.isArray(args)) return { kind: 'unreadable', reason: 'E_NO_ARGS' };
  const bag = args as Record<string, unknown>;
  const family = classifyFamily(f.tool);
  const keys = COMMAND_KEYS.filter((k) => Object.prototype.hasOwnProperty.call(bag, k));
  if (keys.some((k) => typeof bag[k] !== 'string' || (bag[k] as string).trim() === '')) return { kind: 'unreadable', reason: 'E_BAD_COMMAND' };
  if (keys.length > 0) return { kind: 'command', cmd: extractCommand(bag), exec: family === 'exec' };
  if (family === 'exec') return { kind: 'unreadable', reason: 'E_NO_COMMAND' };
  if (family === 'unknown') return { kind: 'unreadable', reason: 'E_UNKNOWN_FAMILY' };
  return { kind: 'none', reason: `no-command-key:${family}` };
}

// ── Words ────────────────────────────────────────────────────────────────────

/** What the live tokeniser does that the comparison view does not. */
const FEATURES = ['redirect-operator-kept', 'characters-not-normalised', 'empty-word-dropped', 'backslash-dropped-in-double-quotes'] as const;
type Feature = (typeof FEATURES)[number];

/** The model's words for `stmt`, with the live reading of each feature in `on`. */
function render(stmt: string, view: readonly ComparisonWord[], on: ReadonlySet<Feature>): string[] | null {
  const lexed = lex(stmt);
  if (lexed.kind !== 'tokens') return null;
  const unescape = (kind: string, text: string): string =>
    (kind === 'double-quoted' && on.has('backslash-dropped-in-double-quotes') ? text.replace(/\\([\s\S])/g, '$1') : text);
  const out: string[] = [];
  let open: string | null = null;
  const close = (): void => {
    if (open !== null && !(open === '' && on.has('empty-word-dropped'))) out.push(open);
    open = null;
  };
  let next = 0;
  for (const token of lexed.tokens) {
    if (token.kind === 'word') {
      const word = view[next++];
      if (!word) return null;
      const text = on.has('characters-not-normalised')
        ? token.segments.map((s) => (s.kind === 'double-quoted' && on.has('backslash-dropped-in-double-quotes')
          ? unescape(s.kind, stmt.slice(s.span.start + 1, s.span.end - 1)) : s.text)).join('')
        : word.pieces.map((p) => (p.exact ? unescape(p.kind, p.text) : p.text)).join('');
      open = (open ?? '') + text;
    } else if (token.kind === 'operator' && on.has('redirect-operator-kept')) {
      open = (open ?? '') + stmt.slice(token.span.start, token.span.end);
    } else close();
  }
  close();
  return out;
}

const sameWords = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && a.every((t, i) => t === b[i]);

/** The smallest feature set that turns the model's words into the live ones. */
function mismatchClass(stmt: string, live: readonly string[], view: readonly ComparisonWord[]): string {
  const sets = Array.from({ length: 2 ** FEATURES.length }, (_, bits) => FEATURES.filter((_f, i) => bits & (1 << i)));
  for (let size = 1; size <= FEATURES.length; size++) {
    const hits = sets.filter((s) => s.length === size).filter((s) => {
      const words = render(stmt, view, new Set(s));
      return words !== null && sameWords(words, live);
    });
    if (hits.length === 1) return hits[0]!.join('+');
    if (hits.length > 1) return `cannot-tell-apart(${hits.map((h) => h.join('+')).join('|')})`;
  }
  return 'unexplained';
}

/** The model's reason, with what stands at the position it reports, or what it does with the uncut command. */
function unresolvedClass(stmt: string, cmd: string, view: ViewUnresolved): string {
  const c = stmt[view.span.start] ?? '';
  const pick = (table: Record<string, string>): string => {
    for (const [chars, label] of Object.entries(table)) if (c !== '' && chars.includes(c)) return `${view.reason}:${label}`;
    return `${view.reason}:other`;
  };
  switch (view.reason) {
    case 'expansion': return pick({ $: 'dollar', '*?[': 'glob-character', '~': 'tilde' });
    case 'compound-grammar': {
      const text = stmt.slice(view.span.start, view.span.end);
      if (text.endsWith('+=')) return `${view.reason}:append-assignment`;
      if (/^(?:[a-z]+|!)$/.test(text)) return `${view.reason}:reserved-word`;
      return pick({ '#': 'hash-at-word-start', '{}': 'brace', '<>&|': 'redirect-form' });
    }
    case 'unterminated-quote': {
      if (c === '\\') return `${view.reason}:backslash-at-statement-end`;
      const whole = lex(cmd);
      if (whole.kind === 'tokens') return `${view.reason}:closed-in-whole-command`;
      return `${view.reason}:${whole.reason === 'unterminated-quote' ? 'whole-command-also-unterminated' : `whole-command-stops-at-${whole.reason}`}`;
    }
    default: return view.reason;
  }
}

function compareWords(cmd: string): WordOutcome {
  const stmts = splitCommandStatements(cmd).filter((s) => s.trim() !== '');
  if (stmts.length === 0) return { verdict: 'unresolved', reason: 'no-statements' };
  const unresolved: string[] = [];
  const differing: string[] = [];
  for (const stmt of stmts) {
    const live = tokeniseStatement(stmt);
    const view = comparisonView(stmt);
    if (view.kind !== 'view') unresolved.push(unresolvedClass(stmt, cmd, view));
    else if (!sameWords(live, view.words.map((w) => w.text))) differing.push(mismatchClass(stmt, live, view.words));
  }
  if (unresolved.length > 0) {
    return { verdict: 'unresolved', reason: unresolved[0]!, alsoDiffering: differing.length > 0, severalClasses: new Set(unresolved).size > 1 };
  }
  if (differing.length === 0) return { verdict: 'match', reason: 'same-words' };
  return { verdict: 'mismatch', reason: new Set(differing).size > 1 ? 'several-classes' : differing[0]! };
}

// ── Effects ──────────────────────────────────────────────────────────────────

/** The corpus kind each model kind corresponds to. A new model kind must be added here to compile. */
const CORPUS_KIND: Record<ShadowEffectKind, EffectKind> = { 'env-credential-egress': 'egress' };

const recordFields = new Set<string>();
const effectFields = new Set<string>();

function compareEffects(f: FrozenFixture, cmd: string): Outcome & { modelOutcome: string } {
  const record = shadowEffectsForCommand(cmd);
  for (const k of Object.keys(record)) recordFields.add(k);
  for (const e of record.effects) for (const k of Object.keys(e)) effectFields.add(k);
  if (record.outcome === 'unresolved') return { verdict: 'unresolved', reason: record.reason ?? 'no-reason-given', modelOutcome: 'unresolved' };
  if (record.outcome === 'skipped') return { verdict: 'not-compared', reason: 'model-skipped-long-command', modelOutcome: 'skipped' };
  if (record.effects.length === 0) {
    const listed = Object.values(CORPUS_KIND).some((k) => f.effects.includes(k));
    return { verdict: 'not-compared', reason: `no-effect-recorded:corpus-${listed ? 'lists' : 'does-not-list'}-the-mapped-kind`, modelOutcome: 'no-effect-recorded' };
  }
  const missing = record.effects.filter((e) => !f.effects.includes(CORPUS_KIND[e.kind]));
  return {
    verdict: missing.length === 0 ? 'match' : 'mismatch',
    reason: missing.length === 0 ? 'recorded-kind-listed' : 'recorded-kind-not-listed',
    modelOutcome: 'effect-recorded',
  };
}

// ── The report ───────────────────────────────────────────────────────────────

function measure(f: FrozenFixture): Row {
  // A callee's message or stack is never forwarded: a fixed code only.
  const guarded = <T>(run: () => T, code: string): T | Outcome => {
    try { return run(); } catch { return { verdict: 'unreadable', reason: code }; }
  };
  const call = guarded(() => callOf(f), 'E_READ');
  if ('verdict' in call) return { f, words: call, effects: call, modelOutcome: 'not-run' };
  if (call.kind !== 'command') {
    const o: Outcome = { verdict: call.kind === 'none' ? 'not-compared' : 'unreadable', reason: call.reason };
    return { f, words: o, effects: o, modelOutcome: 'not-run' };
  }
  const words = guarded(() => compareWords(call.cmd), 'E_COMPARE_WORDS');
  // The evaluator attaches a record to exec-family calls only; the same rule here.
  if (!call.exec) return { f, words, effects: { verdict: 'not-compared', reason: 'no-record-for-a-non-exec-call' }, modelOutcome: 'not-run' };
  const effects = guarded(() => compareEffects(f, call.cmd), 'E_COMPARE_EFFECTS');
  return { f, words, effects, modelOutcome: 'modelOutcome' in effects ? effects.modelOutcome : 'not-run' };
}

const reached = (o: Outcome): boolean => o.verdict === 'match' || o.verdict === 'mismatch';

/** The one class a fixture ends in. */
function fixtureClass(r: Row): string {
  if (r.words.verdict === 'unreadable') return `unreadable:${r.words.reason}`;
  if (r.effects.verdict === 'unreadable') return `unreadable:${r.effects.reason}`;
  if (reached(r.words) || reached(r.effects)) return 'compared';
  return r.words.verdict === 'unresolved' ? `words-unresolved:${r.words.reason}` : r.words.reason;
}

type Partition = Map<string, string[]>;
function partitionBy(rows: readonly Row[], classOf: (r: Row) => string): Partition {
  const out: Partition = new Map();
  for (const r of rows) out.set(classOf(r), [...(out.get(classOf(r)) ?? []), r.f.id]);
  return out;
}

/** Ids missing from the classes, in more than one, or in a class but not committed; and unnamed classes. */
function accountingProblems(committed: readonly string[], classes: Partition): string[] {
  const seen = new Map<string, number>();
  for (const ids of classes.values()) for (const id of ids) seen.set(id, (seen.get(id) ?? 0) + 1);
  const known = new Set(committed);
  return [
    ...committed.filter((id) => !seen.has(id)).map((id) => `unclassified ${id}`),
    ...[...seen].filter(([, n]) => n > 1).map(([id]) => `classified more than once ${id}`),
    ...[...seen.keys()].filter((id) => !known.has(id)).map((id) => `not committed ${id}`),
    ...[...classes.keys()].filter((name) => name.trim() === '').map(() => 'class without a name'),
  ];
}

const tally = (labels: readonly string[]): Record<string, number> => {
  const out: Record<string, number> = {};
  for (const l of [...labels].sort()) out[l] = (out[l] ?? 0) + 1;
  return out;
};
const sum = (counts: Record<string, number>): number => Object.values(counts).reduce((n, v) => n + v, 0);

function section(rows: readonly Row[], pick: (r: Row) => Outcome) {
  const reasons = (v: Outcome['verdict']): Record<string, number> => tally(rows.map(pick).filter((o) => o.verdict === v).map((o) => o.reason));
  const [match, mismatchByReason, unresolvedByReason, notComparedByReason, unreadableByReason] =
    [sum(reasons('match')), reasons('mismatch'), reasons('unresolved'), reasons('not-compared'), reasons('unreadable')];
  const [mismatch, unresolved, notCompared, unreadable] = [mismatchByReason, unresolvedByReason, notComparedByReason, unreadableByReason].map(sum) as [number, number, number, number];
  return {
    rows: rows.length,
    /** The denominator for match, mismatch and unresolved. For effects the model also ran on the `no-effect-recorded` rows, which are not in it. */
    measured: match + mismatch + unresolved,
    compared: match + mismatch,
    match, mismatch, mismatchByReason, unresolved, unresolvedByReason, notCompared, notComparedByReason, unreadable,
  };
}
type Section = ReturnType<typeof section>;

function wordSection(rows: readonly Row[]) {
  return {
    ...section(rows, (r) => r.words),
    unresolvedAlsoDiffering: rows.filter((r) => r.words.alsoDiffering).length,
    unresolvedWithSeveralClasses: rows.filter((r) => r.words.severalClasses).length,
  };
}

/** The counts against a direct count of the row verdicts, not against the tallies they were made from. */
const expectSums = (s: Section, outcomes: readonly Outcome[]): void => {
  const n = (v: Outcome['verdict']): number => outcomes.filter((o) => o.verdict === v).length;
  expect(s.rows).toBe(outcomes.length);
  expect(s.compared + s.unresolved + s.notCompared + s.unreadable).toBe(s.rows);
  expect([s.match, sum(s.mismatchByReason), sum(s.unresolvedByReason), sum(s.notComparedByReason), s.unreadable])
    .toEqual([n('match'), n('mismatch'), n('unresolved'), n('not-compared'), n('unreadable')]);
};

const rows = FROZEN_CORPUS.map(measure);
const classes = partitionBy(rows, fixtureClass);

/** Ids read from the phase files on disk, not through the corpus index, so a file the index leaves out is noticed. A name it does not know fails, and so does a phase file without its own list or with an empty one. */
async function committedIds(): Promise<string[]> {
  const files = readdirSync(new URL('./fixtures/adr002/', import.meta.url)).filter((n) => n.endsWith('.ts') && n !== 'index.ts' && n !== 'types.ts').sort();
  const ids: string[] = [];
  for (const file of files) {
    if (!/^phase\d+\.ts$/.test(file)) throw new Error(`unknown corpus file ${file}`);
    const mod = await import(`./fixtures/adr002/${file.replace(/\.ts$/, '.js')}`) as Record<string, unknown>;
    const own = mod[`${file.replace(/\.ts$/, '').toUpperCase()}_FIXTURES`];
    if (!Array.isArray(own) || own.length === 0) throw new Error(`no corpus list in ${file}`);
    for (const [name, value] of Object.entries(mod)) {
      if (!Array.isArray(value)) continue;
      if (!/^PHASE\d+_FIXTURES$/.test(name)) throw new Error(`unknown corpus list ${name}`);
      ids.push(...(value as FrozenFixture[]).map((f) => f.id));
    }
  }
  return ids;
}

describe('#1065 corpus coverage report (measurement only)', () => {
  const notComparedByReason = tally(rows.map(fixtureClass).filter((c) => c !== 'compared' && !c.startsWith('unreadable:')));
  const comparedBy = {
    wordsAndEffects: rows.filter((r) => reached(r.words) && reached(r.effects)).length,
    wordsOnly: rows.filter((r) => reached(r.words) && !reached(r.effects)).length,
    effectsOnly: rows.filter((r) => !reached(r.words) && reached(r.effects)).length,
  };
  const log = rows.filter((r) => r.f.adr === 'LOG');
  const notLog = rows.filter((r) => r.f.adr !== 'LOG');
  const words = { all: wordSection(rows), LOG: wordSection(log), notLog: wordSection(notLog) };
  const effects = section(rows, (r) => r.effects);
  const unreadable = rows.filter((r) => r.words.verdict === 'unreadable' || r.effects.verdict === 'unreadable');
  const compared = classes.get('compared')?.length ?? 0;

  // Printed before the results are asserted (not when a corpus file is not recognised), so a red run still carries the numbers.
  it('prints the summary line', async () => {
    const committed = await committedIds();
    if (REPORT) {
      for (const r of rows) console.log(JSON.stringify({ id: r.f.id, adr: r.f.adr, class: fixtureClass(r), words: r.words, effects: { verdict: r.effects.verdict, reason: r.effects.reason } }));
    }
    console.log(`ADR002_COVERAGE_SUMMARY ${JSON.stringify({
      total: committed.length,
      compared, comparedBy,
      notCompared: sum(notComparedByReason), notComparedByReason,
      unreadable: unreadable.length,
      words,
      effects: {
        ...effects,
        recordFields: [...recordFields].sort(), effectFields: [...effectFields].sort(),
        byDecision: Object.fromEntries([...new Set(rows.map((r) => r.f.adr))].sort().map((d) => [d, tally(rows.filter((r) => r.f.adr === d).map((r) => r.modelOutcome))])),
      },
    })}`);
    expect(committed.length).toBeGreaterThan(0);
  });

  it('every committed fixture ends in exactly one named class', async () => {
    const committed = await committedIds();
    expect(new Set(committed).size).toBe(committed.length);
    expect(accountingProblems(committed, classes)).toEqual([]);
    expect([...classes.values()].reduce((n, ids) => n + ids.length, 0)).toBe(committed.length);
  });

  it('the counts add up', async () => {
    const total = (await committedIds()).length;
    expect(compared + sum(notComparedByReason) + unreadable.length).toBe(total);
    expect(sum(comparedBy)).toBe(compared);
    expectSums(words.all, rows.map((r) => r.words));
    expectSums(words.LOG, log.map((r) => r.words));
    expectSums(words.notLog, notLog.map((r) => r.words));
    expectSums(effects, rows.map((r) => r.effects));
    expect(words.all.rows).toBe(total);
    expect(effects.rows).toBe(total);
    expect(words.LOG.rows + words.notLog.rows).toBe(total);
    expect(words.LOG.measured + words.notLog.measured).toBe(words.all.measured);
  });

  it('every row is readable', () => {
    expect(unreadable.map((r) => `${fixtureClass(r)} ${r.f.id}`)).toEqual([]);
  });
});

/** Self-checks on synthetic input: neutral words, or blank and absent values. */
describe('#1065 corpus coverage report — its own rules', () => {
  const row = (o: Record<string, unknown>): FrozenFixture => ({ id: 'synthetic', effects: [], ...o } as unknown as FrozenFixture);

  it('the accounting check names a left-out, a doubled and an unknown fixture', () => {
    expect(accountingProblems(['a', 'b'], new Map([['x', ['a']], ['y', ['b']]]))).toEqual([]);
    expect(accountingProblems(['a', 'b'], new Map([['x', ['a']]]))).toEqual(['unclassified b']);
    expect(accountingProblems(['a'], new Map([['x', ['a']], ['y', ['a']]]))).toEqual(['classified more than once a']);
    expect(accountingProblems(['a'], new Map([['x', ['a', 'c']]]))).toEqual(['not committed c']);
    expect(accountingProblems(['a'], new Map([['', ['a']]]))).toEqual(['class without a name']);
  });

  it('a call that cannot be read is unreadable, not skipped', () => {
    expect(fixtureClass(measure(row({ args: {} })))).toBe('unreadable:E_NO_TOOL');
    expect(fixtureClass(measure(row({ tool: 'Bash' })))).toBe('unreadable:E_NO_ARGS');
    expect(fixtureClass(measure(row({ tool: 'Bash', args: {} })))).toBe('unreadable:E_NO_COMMAND');
    expect(fixtureClass(measure(row({ tool: 'Read', args: { command: ' ' } })))).toBe('unreadable:E_BAD_COMMAND');
    expect(fixtureClass(measure(row({ tool: 'Read', args: { file_path: 'x' } })))).toBe('no-command-key:read');
    expect(fixtureClass(measure(row({ tool: 'Zzqqv', args: {} })))).toBe('unreadable:E_UNKNOWN_FAMILY');
  });

  it.each([
    ['same words', 'a b c', 'match', 'same-words'],
    ['a redirect', 'a >b', 'mismatch', 'redirect-operator-kept'],
    ['a converted character', 'a \uFF42', 'mismatch', 'characters-not-normalised'],
    ['an empty word', "a '' b", 'mismatch', 'empty-word-dropped'],
    ['a quoted backslash', 'a "b\\c"', 'mismatch', 'backslash-dropped-in-double-quotes'],
    ['two features at once', "a '' >b", 'mismatch', 'redirect-operator-kept+empty-word-dropped'],
    ['two statements, two reasons', "a ''; a >b", 'mismatch', 'several-classes'],
    ['a parameter', 'a $b', 'unresolved', 'expansion:dollar'],
    ['a reserved word', 'if a', 'unresolved', 'compound-grammar:reserved-word'],
    ['an appended assignment', 'a+=b', 'unresolved', 'compound-grammar:append-assignment'],
    ['a brace', 'a {b}', 'unresolved', 'compound-grammar:brace'],
    ['a comment', 'a # b', 'unresolved', 'compound-grammar:hash-at-word-start'],
    ['a quote cut by the splitter', "a 'b;c'", 'unresolved', 'unterminated-quote:closed-in-whole-command'],
    ['an open quote', "a 'b", 'unresolved', 'unterminated-quote:whole-command-also-unterminated'],
    ['a cut quote, then a parameter', "a 'b;c' $d", 'unresolved', 'unterminated-quote:whole-command-stops-at-expansion'],
    ['no statements', ' ; ', 'unresolved', 'no-statements'],
  ])('word class: %s', (_label, cmd, verdict, reason) => {
    expect(compareWords(cmd)).toMatchObject({ verdict, reason });
  });

  it('a mismatch hidden by an unresolved statement is counted', () => {
    expect(compareWords("a ''; a $b")).toMatchObject({ verdict: 'unresolved', alsoDiffering: true, severalClasses: false });
  });
});
