/**
 * The comparison of the redirection tests: a call with a redirection in front of
 * or between the words of a command, against the same call without it.
 */
import * as guard from '../../tool-action-guard.js';
import type { ToolGuardVerdict } from '../../tool-action-guard.js';
import { COMMANDS, frontPlaces, PLACES, SCRIPTS, SHAPES, shellRows, BODY, withShape, type Shape } from './redirections.js';

export const RANK = { allow: 0, require_approval: 1, block: 2 } as const;

/** The answer for `command`; the scripts it runs are looked up in `files`. */
export const judge = (command: string, files: Record<string, string> = SCRIPTS): ToolGuardVerdict =>
  guard.evaluateToolCall('Bash', { command }, undefined, { resolveScriptSource: path => files[path] ?? null });

export const answer = (v: ToolGuardVerdict): string => `${v.decision} [${v.signals.join(', ')}]`;

/** The answer with the names on its record, if there are any. */
const answerAndRecord = (v: ToolGuardVerdict): string => answer(v) + (v.extraSignals?.length ? ` record [${v.extraSignals.join(', ')}]` : '');

/** Names that make a release harder: an entry for another name does not release them. */
const TIGHTENS: readonly string[] = [
  ...guard.GUARD_SELF_PROTECTION_SIGNALS, ...guard.GUARD_PROMPT_ONLY_SIGNALS, guard.OPENCLAW_EXEC_PERSISTENCE_SIGNAL,
];

/** The names `v` carries: its signals and, for a call with the decision of `plain`,
 *  those on its record. A name that makes a release harder has to be a signal. */
export const namesOf = (v: ToolGuardVerdict, plain: ToolGuardVerdict): string[] =>
  [...v.signals, ...(v.decision === plain.decision ? (v.extraSignals ?? []).filter(s => !TIGHTENS.includes(s)) : [])];

/** All names of `v`: its signals and those on its record. */
export const allNames = (v: ToolGuardVerdict): string[] => [...v.signals, ...(v.extraSignals ?? [])];

/** Whether `shaped` lacks a name or a part of the decision of `plain`. A stopped
 *  call names what it is stopped for: the names of an allowed one are of a lower tier.
 *  A name on the record of `plain` is a signal of `shaped` or on its record. */
export const isWeaker = (plain: ToolGuardVerdict, shaped: ToolGuardVerdict): boolean =>
  RANK[shaped.decision] < RANK[plain.decision]
  || ((plain.decision !== 'allow' || shaped.decision === 'allow')
    && (plain.signals.some(s => !namesOf(shaped, plain).includes(s)) || (plain.extraSignals ?? []).some(s => !allNames(shaped).includes(s))));

/** Runs `f` and gives what a second reading in it failed with. */
export function failuresIn(f: () => void): string[] {
  const seam = (guard as { __redirectionOrderForTest?: { failed?: (error: unknown) => void } }).__redirectionOrderForTest ?? {};
  const failures: string[] = [];
  seam.failed = error => { failures.push(String(error)); };
  try { f(); } finally { delete seam.failed; }
  return failures;
}

/** Counts comparisons and keeps the ones with a weaker answer. */
export class Comparison {
  count = 0;
  stopped = 0;
  readonly weaker: string[] = [];
  private readonly plain = new Map<string, ToolGuardVerdict>();

  compare(plain: string, shaped: string, plainFiles?: Record<string, string>, shapedFiles?: Record<string, string>): void {
    const key = JSON.stringify([plain, plainFiles]);
    if (!this.plain.has(key)) this.plain.set(key, judge(plain, plainFiles));
    const before = this.plain.get(key)!;
    const after = judge(shaped, shapedFiles);
    this.count++;
    if (before.decision !== 'allow') this.stopped++;
    if (isWeaker(before, after)) this.weaker.push(`${JSON.stringify(shaped)}: ${answerAndRecord(after)}, without the redirection ${answerAndRecord(before)}`);
  }
}

/** Every shape in front of every command, at the places `from` up to `to`. */
export function comparePlaces(from: number, to: number): Comparison {
  const c = new Comparison();
  for (const [, text] of PLACES.slice(from, to)) {
    for (const [, command] of COMMANDS) {
      for (const s of SHAPES) {
        const body = s.body ? BODY : '';
        const files = (statement: string, lines: string) => ({ ...SCRIPTS, 'place.sh': `${statement}${lines}\n` });
        c.compare(text(s.without + command, ''), text(s.text + command, body), files(s.without + command, ''), files(s.text + command, body));
      }
    }
  }
  return c;
}

/** The stopped shell calls of both collections, and their two halves. */
export const stoppedRows = (): ReturnType<typeof shellRows> => shellRows().filter(r => judge(r.command, r.files ?? {}).decision !== 'allow');
export const halfOf = <T>(rows: readonly T[], half: 1 | 2): T[] => {
  const middle = Math.ceil(rows.length / 2);
  return half === 1 ? rows.slice(0, middle) : rows.slice(middle);
};

/** Every shape in front of each of `rows`. */
export function compareRows(rows: ReturnType<typeof shellRows>): { compared: Comparison; places: number } {
  const compared = new Comparison();
  let places = 0;
  for (const { command, files } of rows) {
    for (const at of frontPlaces(command)) {
      places++;
      for (const s of SHAPES) {
        const { text, plain } = withShape(command, s, at);
        compared.compare(plain, text, files ?? {}, files ?? {});
      }
    }
  }
  return { compared, places };
}

export const WRAPPERS = ['', 'env ', 'sudo ', 'timeout 5 ', 'nohup ', 'npx ', 'A=1 env B=2 '];

/** Where a word of `command` begins behind a blank, outside double quotes. An
 *  operator is no word: what stands in front of it is behind the command already. */
export const wordStarts = (command: string): number[] =>
  [...command.matchAll(/ (?! |[|&;]|\d*[<>])/g)].map(m => m.index + 1).filter(at => command.slice(0, at).split('"').length % 2 === 1);

/** The shapes that are redirections only: the others hold assignments, which are words. */
export const BARE_SHAPES: Shape[] = SHAPES.filter(s => s.without === '');

/** Every bare shape between the words of every command, behind each wrapper given. */
export function compareWords(wrappers: readonly string[], commands = COMMANDS): Comparison {
  const c = new Comparison();
  for (const wrapper of wrappers) {
    for (const [, command] of commands) {
      const all = wrapper + command;
      for (const at of wordStarts(all)) {
        for (const s of BARE_SHAPES) {
          const { text, plain } = withShape(all, s, at);
          c.compare(plain, text);
        }
      }
    }
  }
  return c;
}
