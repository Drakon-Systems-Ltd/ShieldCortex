/**
 * ADR-002 Phase 1, slice 1B (#1065): the inert comparison view.
 *
 * Every input is ordinary lexical structure built from a fixed neutral
 * vocabulary (placeholder words), plus single characters from the Unicode
 * classes the view treats specially. Nothing here calls the live classifier.
 * Not covered, by design: parity with the production tokeniser or the corpora
 * (slice 1C), operator order, descriptor bounds and assignment names.
 */
import { describe, expect, it } from '@jest/globals';
import { lex } from '../lexer.js';
import type { WordToken } from '../lexer.js';
import { comparisonView } from '../normalise.js';
import type { ComparisonView, ViewUnresolved } from '../normalise.js';

function viewOf(source: string): ComparisonView {
  const view = comparisonView(source);
  if (view.kind !== 'view') throw new Error(`unresolved (${view.reason})`);
  return view;
}
function stopOf(source: string): ViewUnresolved {
  const view = comparisonView(source);
  if (view.kind !== 'unresolved') throw new Error('resolved');
  return view;
}
const wordsOf = (source: string): ComparisonView['words'] => viewOf(source).words;
const texts = (source: string): string[] => wordsOf(source).map((w) => w.text);
const ambiguous = (start: number, end: number): ViewUnresolved => ({ kind: 'unresolved', reason: 'ambiguous-normalisation', span: { start, end } });
// Zero width space, left-to-right mark, ideographic space, combining acute accent.
const [ZWSP, LRM, IDEOGRAPHIC_SPACE, ACUTE] = ['\u200B', '\u200E', '\u3000', '\u0301'] as const;
const ORDINARY_INPUTS = [
  '', 'alpha', '  alpha\t beta  ', "alpha 'one two' beta", "alpha '' \"\" beta", 'one\\ two', 'alpha "one \\" two"',
  "al'ph'a\"be\"ta", 'alpha=beta gamma delta', 'alpha ; beta && gamma || delta | one & two\nthree', 'alpha 2> out.txt beta',
  '\uFB01le caf\u00E9 cafe' + ACUTE, `al${ZWSP}pha "be${LRM}ta"`, 'al\\\uD83D\uDE00pha',
];

describe('command-model comparison view (1B)', () => {
  // Titled by index: some inputs hold characters that must not be shown raw.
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
    expect(texts("alpha 'one\ttwo' \"one\ntwo\"")).toEqual(['alpha', 'one\ttwo', 'one\ntwo']); // a quoted tab or newline stays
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
    expect(wordsOf("alpha ''")[1]).toMatchObject({ role: 'argument', span: { start: 6, end: 8 }, text: '', pieces: [] });
  });

  it('joins a backslash escape and marks its piece as not exact', () => {
    const [word] = wordsOf('one\\ two');
    expect(word!.text).toBe('one two');
    expect(word!.pieces).toEqual([
      { kind: 'bare', span: { start: 0, end: 3 }, text: 'one', exact: true },
      { kind: 'escaped', span: { start: 3, end: 5 }, text: ' ', exact: false },
      { kind: 'bare', span: { start: 5, end: 8 }, text: 'two', exact: true },
    ]);
    expect(wordsOf('al\\\uD83D\uDE00pha')[0]!.pieces[1]).toEqual({ kind: 'escaped', span: { start: 2, end: 5 }, text: '\uD83D\uDE00', exact: false });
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
    const [bare, quoted, escaped] = wordsOf(`al${ZWSP}pha "be${LRM}ta" ga\\${ZWSP}mma`);
    expect(bare).toMatchObject({ text: 'alpha', removed: [{ kind: 'ignorable', span: { start: 2, end: 3 }, codePoint: 0x200b }] });
    expect(quoted).toMatchObject({ text: 'beta', removed: [{ kind: 'bidi-control', span: { start: 10, end: 11 }, codePoint: 0x200e }] });
    expect(escaped).toMatchObject({ text: 'gamma', removed: [{ kind: 'ignorable', span: { start: 17, end: 19 }, codePoint: 0x200b }] });
    expect(bare!.pieces.map((p) => p.span)).toEqual([{ start: 0, end: 2 }, { start: 3, end: 6 }]);
    expect(stopOf(`${ZWSP} alpha`)).toEqual(ambiguous(0, 1)); // nothing is left of the first word
  });

  it.each([
    ['a control character in a bare word', 'al\u0001pha', { start: 2, end: 3 }],
    ['a control character in single quotes', "'al\u0001pha'", { start: 3, end: 4 }],
    ['a control character in double quotes', '"al\u0001pha"', { start: 3, end: 4 }],
    ['a control character after a backslash', 'al\\\u0001pha', { start: 2, end: 4 }],
    ['a control character, without the mark after it', 'al\u0001' + ACUTE + 'pha', { start: 2, end: 3 }],
    ['a carriage return', "alpha 'beta\r'", { start: 11, end: 12 }],
    ['a NUL', 'alpha be\u0000ta', { start: 8, end: 9 }],
    ['a delete character', 'alpha\u007F', { start: 5, end: 6 }],
    ['a line separator', 'alpha be\u2028ta', { start: 8, end: 9 }],
    ['an unpaired surrogate', 'al\uD83Dpha', { start: 2, end: 3 }],
    ['a private-use character', 'alpha\uE000', { start: 5, end: 6 }],
    ['a format character that is not removed', 'alpha be\u0600ta', { start: 8, end: 9 }],
  ])('returns unresolved for %s', (_name, source, span) => {
    expect(stopOf(source)).toEqual({ kind: 'unresolved', reason: 'unsupported-character', span });
  });

  it('returns unresolved when a compatibility form would add or change a character the lexer reads', () => {
    expect(stopOf(`alpha${IDEOGRAPHIC_SPACE}beta`)).toEqual(ambiguous(5, 6));
    expect(stopOf('alpha\uFF1Dbeta').reason).toBe('ambiguous-normalisation');
    expect(stopOf(`alpha '${IDEOGRAPHIC_SPACE}'`)).toEqual(ambiguous(7, 8));
    expect(stopOf('alpha=\u0338beta gamma')).toEqual(ambiguous(5, 7));
    expect(stopOf('alpha\uFF0B=beta').reason).toBe('ambiguous-normalisation');
    expect(stopOf(`alpha${IDEOGRAPHIC_SPACE}be\u0001ta`)).toEqual(ambiguous(5, 6)); // the earlier character of the two
  });

  it('returns unresolved for a text with more than 30 marks in a row or one that NFKC would change again', () => {
    expect(texts('alpha e' + ACUTE.repeat(31))).toEqual(['alpha', '\u00E9' + ACUTE.repeat(30)]);
    expect(stopOf('alpha e' + ACUTE.repeat(32))).toEqual(ambiguous(6, 39));
    expect(stopOf(`e${ACUTE.repeat(20)}${ZWSP}${ACUTE.repeat(20)}`).reason).toBe('ambiguous-normalisation');
    // Joining must not leave a mark that would attach to a character from another piece.
    expect(stopOf(`cafe'${ACUTE}'`)).toEqual(ambiguous(0, 7));
    expect(stopOf(`cafe${ZWSP}${ACUTE}`).reason).toBe('ambiguous-normalisation');
  });

  it('passes a lexer unresolved result through unchanged, with no words', () => {
    expect(stopOf('alpha "beta')).toEqual({ kind: 'unresolved', reason: 'unterminated-quote', span: { start: 6, end: 11 } });
    expect(stopOf('alpha $beta')).toEqual({ kind: 'unresolved', reason: 'expansion', span: { start: 6, end: 7 } });
  });

  it('never changes a role or splits a word', () => {
    const shape = (source: string): string[] => wordsOf(source).map((w) => `${w.role}:${w.text}`);
    expect(shape("alpha=beta gamma 'one two' > out.txt")).toEqual(['assignment:alpha=beta', 'command:gamma', 'argument:one two', 'redirect-target:out.txt']);
    expect(shape('\uFF41lpha=beta gamma')).toEqual(['command:alpha=beta', 'argument:gamma']); // the lexer's role, not the text's shape
  });

  it('counts work that grows in step with the input, never faster', () => {
    const unit = `alpha 'one two' "be${LRM}ta" ga\\ mma caf\u00E9 cafe${ACUTE} \uFB01le${ACUTE.repeat(30)} ; `;
    const work = [150, 300, 600].map((count) => viewOf(unit.repeat(count)).work);
    expect(work[1]! / work[0]!).toBeLessThanOrEqual(2);
    expect(work[2]! / work[1]!).toBeLessThanOrEqual(2);
    expect(work[2]).toBeLessThanOrEqual(5 * unit.length * 600);
  });
});
