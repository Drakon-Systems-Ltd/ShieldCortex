/**
 * ADR-002 Phase 1, slice 1B (#1065): the inert comparison view.
 *
 * Every input is ordinary lexical structure built from a fixed neutral
 * vocabulary (placeholder words), plus single characters from the Unicode
 * classes the view treats specially. Nothing here calls the live classifier.
 *
 * Not covered here, by design: word-level parity with the production
 * tokeniser, corpus parity (slice 1C), operator order, descriptor bounds and
 * any meaning given to an assignment name. The view reads words only.
 */
import { describe, expect, it } from '@jest/globals';
import { lex } from '../lexer.js';
import type { WordToken } from '../lexer.js';
import { comparisonView } from '../normalise.js';
import type { ComparisonWord, ViewUnresolved } from '../normalise.js';

function wordsOf(source: string): ComparisonWord[] {
  const view = comparisonView(source);
  if (view.kind !== 'view') throw new Error(`unresolved (${view.reason})`);
  return view.words;
}
function stopOf(source: string): ViewUnresolved {
  const view = comparisonView(source);
  if (view.kind !== 'unresolved') throw new Error('resolved');
  return view;
}
const texts = (source: string): string[] => wordsOf(source).map((w) => w.text);
// Zero width space, left-to-right mark, ideographic space, combining acute accent.
const [ZWSP, LRM, IDEOGRAPHIC_SPACE, ACUTE] = ['\u200B', '\u200E', '\u3000', '\u0301'] as const;
const ORDINARY_INPUTS = [
  '',
  'alpha',
  '  alpha\t beta  ',
  "alpha 'one two' beta",
  "alpha '' \"\" beta",
  'one\\ two',
  'alpha "one \\" two"',
  "al'ph'a\"be\"ta",
  'alpha=beta gamma delta',
  'alpha ; beta && gamma || delta | one & two\nthree',
  'alpha 2> out.txt beta',
  '\uFB01le caf\u00E9 cafe' + ACUTE,
  `al${ZWSP}pha "be${LRM}ta"`,
];

describe('command-model comparison view (1B)', () => {
  // Titled by index: two inputs hold characters that must not be shown raw.
  it.each(ORDINARY_INPUTS)('pieces keep their source ranges for input %#', (source) => {
    const lexed = lex(source);
    const tokens = (lexed.kind === 'tokens' ? lexed.tokens : []).filter((t): t is WordToken => t.kind === 'word');
    const words = wordsOf(source);
    expect(words.map((w) => [w.role, w.span])).toEqual(tokens.map((t) => [t.role, t.span]));
    words.forEach((w, i) => expect(w.span).not.toBe(tokens[i]!.span)); // a copy, never the lexer's own object
    for (const word of words) {
      expect(word.pieces.map((p) => p.text).join('')).toBe(word.text);
      expect(word.text.normalize('NFKC')).toBe(word.text);
      let at = word.span.start;
      const ranges = [...word.pieces, ...word.removed].map((p) => p.span).sort((a, b) => a.start - b.start);
      for (const span of ranges) {
        expect(span.start).toBeGreaterThanOrEqual(at);
        expect(span.end).toBeGreaterThan(span.start);
        at = span.end;
      }
      expect(at).toBeLessThanOrEqual(word.span.end);
      for (const piece of word.pieces) expect(piece.exact).toBe(piece.text === source.slice(piece.span.start, piece.span.end));
    }
  });

  it('leaves a plain word as one exact piece', () => {
    expect(wordsOf('alpha beta')[1]).toEqual({
      kind: 'word', role: 'argument', span: { start: 6, end: 10 }, text: 'beta', removed: [],
      pieces: [{ kind: 'bare', span: { start: 6, end: 10 }, text: 'beta', exact: true }],
    });
    expect(wordsOf('')).toEqual([]);
  });

  it('joins quote segments into one text and keeps how each part was written', () => {
    const [word] = wordsOf("al'ph'a\"be\"ta");
    expect(word!.text).toBe('alphabeta');
    expect(word!.pieces).toEqual([
      { kind: 'bare', span: { start: 0, end: 2 }, text: 'al', exact: true },
      { kind: 'single-quoted', span: { start: 3, end: 5 }, text: 'ph', exact: true },
      { kind: 'bare', span: { start: 6, end: 7 }, text: 'a', exact: true },
      { kind: 'double-quoted', span: { start: 8, end: 10 }, text: 'be', exact: true },
      { kind: 'bare', span: { start: 11, end: 13 }, text: 'ta', exact: true },
    ]);
  });

  it('joins across empty quotes, which add no piece', () => {
    expect(texts("al''pha be\"\"ta")).toEqual(['alpha', 'beta']);
    const [, empty] = wordsOf("alpha ''");
    expect(empty).toMatchObject({ role: 'argument', span: { start: 6, end: 8 }, text: '', pieces: [] });
  });

  it('joins a backslash escape and marks its piece as not exact', () => {
    const [word] = wordsOf('one\\ two');
    expect(word!.text).toBe('one two');
    expect(word!.pieces).toEqual([
      { kind: 'bare', span: { start: 0, end: 3 }, text: 'one', exact: true },
      { kind: 'escaped', span: { start: 3, end: 5 }, text: ' ', exact: false },
      { kind: 'bare', span: { start: 5, end: 8 }, text: 'two', exact: true },
    ]);
  });

  it('maps an escape inside double quotes to its own two-unit range', () => {
    const [, word] = wordsOf('alpha "one \\" two"');
    expect(word!.text).toBe('one " two');
    expect(word!.pieces).toEqual([
      { kind: 'double-quoted', span: { start: 7, end: 11 }, text: 'one ', exact: true },
      { kind: 'double-quoted', span: { start: 11, end: 13 }, text: '"', exact: false },
      { kind: 'double-quoted', span: { start: 13, end: 17 }, text: ' two', exact: true },
    ]);
  });

  it('applies the compatibility form per character and keeps the source range', () => {
    const [ligature, , decomposed] = wordsOf('\uFB01le caf\u00E9 cafe' + ACUTE);
    expect(ligature!.pieces).toEqual([
      { kind: 'bare', span: { start: 0, end: 1 }, text: 'fi', exact: false },
      { kind: 'bare', span: { start: 1, end: 3 }, text: 'le', exact: true },
    ]);
    expect(decomposed!.text).toBe('caf\u00E9');
    expect(decomposed!.pieces[1]).toEqual({ kind: 'bare', span: { start: 12, end: 14 }, text: '\u00E9', exact: false });
    expect(texts('\uFF41lpha \uFF22eta')).toEqual(['alpha', 'Beta']);
  });

  it('records every removed zero-width or direction mark with its range', () => {
    const [bare, quoted] = wordsOf(`al${ZWSP}pha "be${LRM}ta"`);
    expect(bare).toMatchObject({ text: 'alpha', removed: [{ kind: 'ignorable', span: { start: 2, end: 3 }, codePoint: 0x200b }] });
    expect(quoted).toMatchObject({ text: 'beta', removed: [{ kind: 'bidi-control', span: { start: 10, end: 11 }, codePoint: 0x200e }] });
    expect(bare!.pieces.map((p) => p.span)).toEqual([{ start: 0, end: 2 }, { start: 3, end: 6 }]);
  });

  it.each([
    ['a bare word', 'al\u0001pha', { start: 2, end: 3 }],
    ['single quotes', "'al\u0001pha'", { start: 3, end: 4 }],
    ['double quotes', '"al\u0001pha"', { start: 3, end: 4 }],
    ['a backslash escape', 'al\\\u0001pha', { start: 2, end: 4 }],
    ['a carriage return', "alpha 'beta\r'", { start: 11, end: 12 }],
    ['a NUL', 'alpha be\u0000ta', { start: 8, end: 9 }],
    ['a delete character', 'alpha\u007F', { start: 5, end: 6 }],
    ['a format character that is not removed', 'alpha be\u0600ta', { start: 8, end: 9 }],
  ])('returns unresolved for a control or format character: %s', (_name, source, span) => {
    expect(stopOf(source)).toEqual({ kind: 'unresolved', reason: 'unsupported-character', span });
  });

  it('keeps a tab or newline written inside quotes', () => {
    expect(texts("alpha 'one\ttwo' \"one\ntwo\"")).toEqual(['alpha', 'one\ttwo', 'one\ntwo']);
  });

  it('returns unresolved when a compatibility form would add or change a character the lexer reads', () => {
    expect(stopOf(`alpha${IDEOGRAPHIC_SPACE}beta`)).toEqual({ kind: 'unresolved', reason: 'ambiguous-normalisation', span: { start: 5, end: 6 } });
    expect(stopOf('alpha\uFF1Dbeta').reason).toBe('ambiguous-normalisation');
    expect(stopOf(`alpha '${IDEOGRAPHIC_SPACE}'`).span).toEqual({ start: 7, end: 8 });
    expect(stopOf('alpha=\u0338beta gamma')).toEqual({ kind: 'unresolved', reason: 'ambiguous-normalisation', span: { start: 5, end: 7 } });
    expect(stopOf('alpha\uFF0B=beta').reason).toBe('ambiguous-normalisation');
    expect(stopOf(`alpha${IDEOGRAPHIC_SPACE}be\u0001ta`).span).toEqual({ start: 5, end: 6 }); // the first problem in source order
  });

  it('returns unresolved when the text would hold more than 30 combining marks in a row', () => {
    expect(texts('alpha e' + ACUTE.repeat(31))).toEqual(['alpha', '\u00E9' + ACUTE.repeat(30)]);
    expect(stopOf('alpha e' + ACUTE.repeat(32))).toEqual({ kind: 'unresolved', reason: 'ambiguous-normalisation', span: { start: 6, end: 39 } });
    expect(stopOf(`e${ACUTE.repeat(20)}${ZWSP}${ACUTE.repeat(20)}`).reason).toBe('ambiguous-normalisation');
  });

  it('returns unresolved when joining would combine characters from separate pieces', () => {
    expect(stopOf(`cafe'${ACUTE}'`)).toEqual({ kind: 'unresolved', reason: 'ambiguous-normalisation', span: { start: 0, end: 7 } });
    expect(stopOf(`cafe${ZWSP}${ACUTE}`).reason).toBe('ambiguous-normalisation');
  });

  it('passes a lexer unresolved result through unchanged, with no words', () => {
    expect(stopOf('alpha "beta')).toEqual({ kind: 'unresolved', reason: 'unterminated-quote', span: { start: 6, end: 11 } });
    expect(stopOf('alpha $beta')).toEqual({ kind: 'unresolved', reason: 'expansion', span: { start: 6, end: 7 } });
  });

  it('never changes a role or splits a word', () => {
    const shape = wordsOf("alpha=beta gamma 'one two' > out.txt").map((w) => `${w.role}:${w.text}`);
    expect(shape).toEqual(['assignment:alpha=beta', 'command:gamma', 'argument:one two', 'redirect-target:out.txt']);
  });
});
