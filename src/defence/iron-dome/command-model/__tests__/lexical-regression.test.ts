/**
 * ADR-002 Phase 1, slice 1C (#1065): lexical regression pins for the merged
 * lexer (1A) and comparison view (1B).
 *
 * INERT. A test file only: it exports nothing and nothing imports it. Every
 * input is ordinary lexical structure built from placeholder words: plain
 * words, blank runs, single and double quotes, empty words and a backslash
 * before an ordinary character. Each row pins the exact token ranges, segment
 * ranges and joined text, so a later change cannot move them unnoticed. The
 * expected values were worked out by hand from the stated quoting rules.
 *
 * This is the neutral half of row 1C only. Still open, tracked on #1065: the
 * corpus coverage and difference report, and word-level parity with the
 * production tokeniser (it is private). Operators, redirects, assignments and
 * the Unicode classes are left to the 1A and 1B suites; an operator character
 * written inside quotes or after a backslash is not pinned here.
 */
import { describe, expect, it } from '@jest/globals';
import type { Span } from '../ast.js';
import { lex } from '../lexer.js';
import type { LexedTokens, WordToken } from '../lexer.js';
import { comparisonView } from '../normalise.js';
import type { ComparisonView } from '../normalise.js';

const range = (span: Span): string => `${span.start}-${span.end}`;

function tokensOf(source: string): LexedTokens {
  const result = lex(source);
  if (result.kind !== 'tokens') throw new Error(`unresolved (${result.reason}) for: ${source}`);
  return result;
}
function viewOf(source: string): ComparisonView {
  const view = comparisonView(source);
  if (view.kind !== 'view') throw new Error(`unresolved (${view.reason}) for: ${source}`);
  return view;
}

/** One line per token: `blank 5-6`, or `role 0-5: kind 0-5 <text>, ...` for a word. */
const lexShape = (source: string): string[] =>
  tokensOf(source).tokens.map((t) =>
    t.kind === 'word'
      ? `${t.role} ${range(t.span)}: ${t.segments.map((s) => `${s.kind} ${range(s.span)} <${s.text}>`).join(', ')}`
      : `${t.kind === 'operator' ? t.operator : t.kind} ${range(t.span)}`);

/** One line per word: `role 0-5 <text>: kind 0-5 <text>, ...`; a piece that differs from its source slice ends ` inexact`. */
const viewShape = (source: string): string[] =>
  viewOf(source).words.map((w) =>
    `${w.role} ${range(w.span)} <${w.text}>: ${w.pieces.map((p) => `${p.kind} ${range(p.span)} <${p.text}>${p.exact ? '' : ' inexact'}`).join(', ')}`);

const texts = (source: string): string[] => viewOf(source).words.map((w) => w.text);

interface Pin { name: string; source: string; lexed: string[]; view: string[] }

const PINS: Pin[] = [
  {
    name: 'plain words',
    source: 'alpha beta gamma',
    lexed: ['command 0-5: bare 0-5 <alpha>', 'blank 5-6', 'argument 6-10: bare 6-10 <beta>', 'blank 10-11', 'argument 11-16: bare 11-16 <gamma>'],
    view: ['command 0-5 <alpha>: bare 0-5 <alpha>', 'argument 6-10 <beta>: bare 6-10 <beta>', 'argument 11-16 <gamma>: bare 11-16 <gamma>'],
  },
  {
    name: 'runs of spaces and tabs, leading and trailing',
    source: ' \t alpha\t\t beta \t',
    lexed: ['blank 0-3', 'command 3-8: bare 3-8 <alpha>', 'blank 8-11', 'argument 11-15: bare 11-15 <beta>', 'blank 15-17'],
    view: ['command 3-8 <alpha>: bare 3-8 <alpha>', 'argument 11-15 <beta>: bare 11-15 <beta>'],
  },
  {
    name: 'single quotes keep inner blanks',
    source: "alpha 'one  two'",
    lexed: ['command 0-5: bare 0-5 <alpha>', 'blank 5-6', 'argument 6-16: single-quoted 6-16 <one  two>'],
    view: ['command 0-5 <alpha>: bare 0-5 <alpha>', 'argument 6-16 <one  two>: single-quoted 7-15 <one  two>'],
  },
  {
    name: 'double quotes keep an inner tab',
    source: 'alpha "one\ttwo"',
    lexed: ['command 0-5: bare 0-5 <alpha>', 'blank 5-6', 'argument 6-15: double-quoted 6-15 <one\ttwo>'],
    view: ['command 0-5 <alpha>: bare 0-5 <alpha>', 'argument 6-15 <one\ttwo>: double-quoted 7-14 <one\ttwo>'],
  },
  {
    name: 'a quote mark inside the other kind of quote is ordinary text',
    source: '"it\'s" \'say "one"\'',
    lexed: ['command 0-6: double-quoted 0-6 <it\'s>', 'blank 6-7', 'argument 7-18: single-quoted 7-18 <say "one">'],
    view: ['command 0-6 <it\'s>: double-quoted 1-5 <it\'s>', 'argument 7-18 <say "one">: single-quoted 8-17 <say "one">'],
  },
  {
    name: 'empty quotes are words with an empty text and no piece',
    source: 'alpha \'\' "" beta',
    lexed: ['command 0-5: bare 0-5 <alpha>', 'blank 5-6', 'argument 6-8: single-quoted 6-8 <>', 'blank 8-9', 'argument 9-11: double-quoted 9-11 <>', 'blank 11-12', 'argument 12-16: bare 12-16 <beta>'],
    view: ['command 0-5 <alpha>: bare 0-5 <alpha>', 'argument 6-8 <>: ', 'argument 9-11 <>: ', 'argument 12-16 <beta>: bare 12-16 <beta>'],
  },
  {
    name: 'an empty quote alone is the command word',
    source: "''",
    lexed: ['command 0-2: single-quoted 0-2 <>'],
    view: ['command 0-2 <>: '],
  },
  {
    name: 'adjacent bare and quoted parts are one word',
    source: 'al\'ph\'a"be"ta',
    lexed: ['command 0-13: bare 0-2 <al>, single-quoted 2-6 <ph>, bare 6-7 <a>, double-quoted 7-11 <be>, bare 11-13 <ta>'],
    view: ['command 0-13 <alphabeta>: bare 0-2 <al>, single-quoted 3-5 <ph>, bare 6-7 <a>, double-quoted 8-10 <be>, bare 11-13 <ta>'],
  },
  {
    name: 'an empty quote inside a word stays a segment and adds no piece',
    source: "al''pha",
    lexed: ['command 0-7: bare 0-2 <al>, single-quoted 2-4 <>, bare 4-7 <pha>'],
    view: ['command 0-7 <alpha>: bare 0-2 <al>, bare 4-7 <pha>'],
  },
  {
    name: 'an escaped blank joins two bare runs',
    source: 'one\\ two',
    lexed: ['command 0-8: bare 0-3 <one>, escaped 3-5 < >, bare 5-8 <two>'],
    view: ['command 0-8 <one two>: bare 0-3 <one>, escaped 3-5 < > inexact, bare 5-8 <two>'],
  },
  {
    name: 'a backslash before a letter gives the letter',
    source: 'alpha\\tbeta',
    lexed: ['command 0-11: bare 0-5 <alpha>, escaped 5-7 <t>, bare 7-11 <beta>'],
    view: ['command 0-11 <alphatbeta>: bare 0-5 <alpha>, escaped 5-7 <t> inexact, bare 7-11 <beta>'],
  },
  {
    name: 'an escaped backslash gives one backslash',
    source: 'one\\\\two',
    lexed: ['command 0-8: bare 0-3 <one>, escaped 3-5 <\\>, bare 5-8 <two>'],
    view: ['command 0-8 <one\\two>: bare 0-3 <one>, escaped 3-5 <\\> inexact, bare 5-8 <two>'],
  },
  {
    name: 'escaped quote marks are text and open no quote',
    source: '\\"one\\\' two',
    lexed: ['command 0-7: escaped 0-2 <">, bare 2-5 <one>, escaped 5-7 <\'>', 'blank 7-8', 'argument 8-11: bare 8-11 <two>'],
    view: ['command 0-7 <"one\'>: escaped 0-2 <"> inexact, bare 2-5 <one>, escaped 5-7 <\'> inexact', 'argument 8-11 <two>: bare 8-11 <two>'],
  },
  {
    name: 'inside double quotes a backslash before a letter is kept',
    source: '"one\\two"',
    lexed: ['command 0-9: double-quoted 0-9 <one\\two>'],
    view: ['command 0-9 <one\\two>: double-quoted 1-8 <one\\two>'],
  },
  {
    name: 'inside double quotes an escaped backslash gives one backslash with its two-unit range',
    source: '"one\\\\two"',
    lexed: ['command 0-10: double-quoted 0-10 <one\\two>'],
    view: ['command 0-10 <one\\two>: double-quoted 1-4 <one>, double-quoted 4-6 <\\> inexact, double-quoted 6-9 <two>'],
  },
  {
    name: 'inside double quotes an escaped double quote does not close the quote',
    source: '"one \\" two"',
    lexed: ['command 0-12: double-quoted 0-12 <one " two>'],
    view: ['command 0-12 <one " two>: double-quoted 1-5 <one >, double-quoted 5-7 <"> inexact, double-quoted 7-11 < two>'],
  },
  {
    name: 'inside single quotes a backslash is ordinary text',
    source: "'one\\two'",
    lexed: ['command 0-9: single-quoted 0-9 <one\\two>'],
    view: ['command 0-9 <one\\two>: single-quoted 1-8 <one\\two>'],
  },
];

/** A quote or backslash left open. `start`-`end` is the range the lexer reports. */
const OPEN_ENDED: Array<[name: string, source: string, start: number, end: number]> = [
  ['a single quote with no closing mark', "alpha 'one", 6, 10],
  ['a double quote with no closing mark', 'alpha "one', 6, 10],
  ['a backslash at the end of the input', 'alpha\\', 5, 6],
  ['a backslash at the end of an open double quote', '"one\\', 4, 5],
];

describe('command-model lexical regression (1C)', () => {
  it.each(PINS)('pins the tokens and the comparison view for: $name', ({ source, lexed, view }) => {
    expect(lexShape(source)).toEqual(lexed);
    expect(viewShape(source)).toEqual(view);
  });

  it('gives no token for an empty input and one blank for blanks alone', () => {
    expect(lexShape('')).toEqual([]);
    expect(lexShape('  \t ')).toEqual(['blank 0-4']);
    expect(viewShape('')).toEqual([]);
    expect(viewShape('  \t ')).toEqual([]);
  });

  it.each(PINS)('round-trips the source from token and segment ranges for: $name', ({ source }) => {
    const { tokens } = tokensOf(source);
    let at = 0;
    for (const t of tokens) {
      expect(t.span.start).toBe(at);
      at = t.span.end;
      if (t.kind !== 'word') continue;
      expect(t.segments.map((s) => source.slice(s.span.start, s.span.end)).join('')).toBe(source.slice(t.span.start, t.span.end));
      for (const s of t.segments) {
        const raw = source.slice(s.span.start, s.span.end);
        if (s.kind === 'bare') expect(s.text).toBe(raw);
        if (s.kind === 'single-quoted') expect(`'${s.text}'`).toBe(raw);
        if (s.kind === 'escaped') expect(`\\${s.text}`).toBe(raw);
        if (s.kind === 'double-quoted') expect(raw.startsWith('"') && raw.endsWith('"') && raw.length >= 2).toBe(true);
      }
    }
    expect(at).toBe(source.length);
    expect(tokens.map((t) => source.slice(t.span.start, t.span.end)).join('')).toBe(source);
  });

  it.each(PINS)('keeps the view in step with the lexer for: $name', ({ source }) => {
    const lexedWords = tokensOf(source).tokens.filter((t): t is WordToken => t.kind === 'word');
    const { words } = viewOf(source);
    expect(words.map((w) => [w.role, w.span])).toEqual(lexedWords.map((t) => [t.role, t.span]));
    for (const w of words) {
      expect(w.removed).toEqual([]);
      expect(w.text).toBe(w.pieces.map((p) => p.text).join(''));
      let at = w.span.start;
      for (const p of w.pieces) {
        expect(p.span.start).toBeGreaterThanOrEqual(at);
        expect(p.span.end).toBeGreaterThan(p.span.start);
        expect(p.exact).toBe(p.text === source.slice(p.span.start, p.span.end));
        at = p.span.end;
      }
      expect(at).toBeLessThanOrEqual(w.span.end);
    }
  });

  it('gives one text however an ordinary word is quoted', () => {
    for (const source of ['alpha', "'alpha'", '"alpha"', 'al"ph"a', "'al'pha", "al''pha", 'alph\\a', '\\a\\l\\p\\h\\a']) expect(texts(source)).toEqual(['alpha']);
    for (const source of ["'one two'", '"one two"', 'one\\ two']) expect(texts(source)).toEqual(['one two']);
  });

  it('changes ranges only, never texts or roles, when a blank run changes width', () => {
    const words = [['command', 'alpha'], ['argument', 'beta'], ['argument', 'one two']];
    for (const source of ['alpha beta "one two"', 'alpha  beta   "one two"', '\talpha\tbeta\t"one two"\t', '  alpha \t beta \t "one two"  ']) {
      expect(viewOf(source).words.map((w) => [w.role, w.text])).toEqual(words);
    }
    expect(viewOf('alpha beta "one two"').words.map((w) => range(w.span))).toEqual(['0-5', '6-10', '11-20']);
    expect(viewOf('alpha  beta   "one two"').words.map((w) => range(w.span))).toEqual(['0-5', '7-11', '14-23']);
    expect(texts('alpha "one  two"')).toEqual(['alpha', 'one  two']);
  });

  it.each(OPEN_ENDED)('returns unresolved, with no tokens and no words, for %s', (_name, source, start, end) => {
    const lexed = lex(source);
    expect(lexed).toMatchObject({ kind: 'unresolved', reason: 'unterminated-quote', span: { start, end } });
    expect(lexed).not.toHaveProperty('tokens');
    expect(comparisonView(source)).toEqual({ kind: 'unresolved', reason: 'unterminated-quote', span: { start, end } });
  });
});
