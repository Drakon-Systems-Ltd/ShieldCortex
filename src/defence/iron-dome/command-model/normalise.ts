/**
 * ADR-002 Phase 1, slice 1B (#1065): a comparison view of lexed words.
 *
 * INERT. Nothing outside this folder imports it, it is not a package export,
 * and the live classifier does not use it. It evaluates nothing and makes no
 * decision. It reads words only: operators, descriptor numbers, statement
 * order and the meaning of an assignment name are outside it.
 *
 * For each word the lexer produced, the view gives one `text` to compare
 * against: quote and backslash segments joined, each character in its
 * Unicode compatibility form (NFKC), and default-ignorable characters
 * (zero-width, direction controls, variation selectors) taken out. The raw
 * source is never changed and nothing is dropped without a record:
 *
 * - every part of `text` is a `Piece` with the source range it came from and
 *   the way it was written; `exact` says the piece equals its source slice;
 * - every character taken out is listed in `removed` with its range;
 * - an empty quote adds no piece; it stays in the token's own segments.
 *
 * The role is the lexer's, copied. The view never lexes its own `text`, so a
 * joined or converted character cannot split a word or change its role, and
 * the shape of `text` (a reserved word, `name=`) is not checked again.
 *
 * It returns `unresolved`, with no words, for any lexer reason (passed through
 * unchanged, before any word is read) and when it cannot give that answer:
 *
 * - `unsupported-character`: a C0 or C1 control character or DEL (tab and newline excepted; carriage return included), a line or
 *   paragraph separator, U+1680, an unpaired surrogate, or a format, private-use or unassigned code point, in any segment;
 *   default-ignorable code points are matched first, so a format or unassigned one of those is listed in `removed`, not refused as unsupported;
 * - `ambiguous-normalisation`: NFKC would change a character group that
 *   holds, or would gain, a character the lexer reads (a blank, an operator,
 *   a quote and so on); a `text` with more than 30 combining marks in a row;
 *   a `text` that is not stable under NFKC (a mark that would attach to a
 *   character from another piece, decomposed Hangul, a halfwidth kana voicing
 *   mark); or a word with nothing left after removal;
 * - `span-mismatch`: this file and the lexer disagree about a segment (a defect, not an input).
 *
 * The character classes and NFKC come from the runtime's Unicode tables, so
 * a result can differ between Node versions for newly assigned characters.
 *
 * COST. `work` is a counter (the lexer's count plus one per code unit handed to NFKC: each group once, each `text` once), not a measure of the normaliser's own work. That work is
 * bounded by shape: a group is one code point plus at most 30 marks; `text` comes from at most 65,536 code units of source and is refused at 31 `\p{M}` in a row before its call.
 * That caps `text` as joined, not its decomposed form, and is NOT the UAX #15 stream-safe format. A decomposed run can pass 30 marks but is at most 3 + 30 x 3 = 93 marks: each
 * code point of `text` is NFKC output, so a non-mark gives at most 3 trailing marks and a mark at most 3 code points (Unicode 17.0 tables, read by hand, not pinned by a test).
 */
import type { Segment, SegmentKind, Span, UnresolvedReason, WordRole } from './ast.js';
import { lex } from './lexer.js';
import type { WordToken } from './lexer.js';

export type ViewUnresolvedReason = UnresolvedReason | 'unsupported-character' | 'ambiguous-normalisation' | 'span-mismatch';

export interface Piece {
  kind: SegmentKind;
  /** The source range this text came from, without quote marks. */
  span: Span;
  text: string;
  /** True when `text` equals `source.slice(span.start, span.end)`. */
  exact: boolean;
}
/** A character left out of `text`. Show `codePoint` as a number, never the raw character. */
export interface Removed { kind: 'bidi-control' | 'ignorable'; span: Span; codePoint: number }
export interface ComparisonWord { kind: 'word'; role: WordRole; span: Span; text: string; pieces: Piece[]; removed: Removed[] }
export interface ComparisonView { kind: 'view'; words: ComparisonWord[]; work: number }
export interface ViewUnresolved { kind: 'unresolved'; reason: ViewUnresolvedReason; span: Span }

const IGNORABLE = /\p{Default_Ignorable_Code_Point}/u;
const UNSUPPORTED = /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u1680\p{Zl}\p{Zp}\p{Cs}\p{Cf}\p{Co}\p{Cn}]/u;
const MARK = `(?:(?!${IGNORABLE.source})\\p{M})`;
/** A removable character (1), an unsupported one (2), a base character with up to 30 marks, or marks alone. */
const GROUP = new RegExp(`(${IGNORABLE.source})|(${UNSUPPORTED.source})|\\P{M}${MARK}{0,30}|${MARK}{1,30}`, 'gu');
const BIDI_CONTROL = /\p{Bidi_Control}/u;
const LONG_MARK_RUN = /\p{M}{31}/u; // 31 marks in a row in `text` as joined; not a stream-safe check, see COST
/** NFKC must not change a group that holds, or would gain, one of these: what the 1A lexer reads, or a control or removable character. */
const FRAGILE = /[\s;&|<>'"\\$`*?[\]~(){}#=+!\p{C}\p{Default_Ignorable_Code_Point}]/u;

/** The source range of each UTF-16 code unit of `segment.text`, by the 1A quoting rules. */
function unitSpans(source: string, segment: Segment): Span[] {
  const { start, end } = segment.span;
  if (segment.kind === 'escaped') return Array.from({ length: segment.text.length }, () => segment.span);
  const spans: Span[] = [];
  const stop = segment.kind === 'bare' ? end : end - 1;
  let at = segment.kind === 'bare' ? start : start + 1;
  while (at < stop) {
    const escape = segment.kind === 'double-quoted' && source[at] === '\\' && '"\\$`'.includes(source[at + 1] ?? ' ');
    spans.push({ start: at, end: (at += escape ? 2 : 1) });
  }
  return spans;
}

function compareWord(source: string, word: WordToken, cost: { work: number }): ComparisonWord | ViewUnresolved {
  const stop = (reason: ViewUnresolvedReason, span: Span): ViewUnresolved => ({ kind: 'unresolved', reason, span: { ...span } });
  const pieces: Piece[] = [];
  const removed: Removed[] = [];
  for (const segment of word.segments) {
    const units = unitSpans(source, segment);
    if (units.length !== segment.text.length) return stop('span-mismatch', segment.span);
    let open: Piece | undefined; // the last exact piece of this segment, while it can still grow
    for (const match of segment.text.matchAll(GROUP)) {
      const raw = match[0];
      const span: Span = { start: units[match.index]!.start, end: units[match.index + raw.length - 1]!.end };
      if (match[2] !== undefined) return stop('unsupported-character', span);
      if (match[1] !== undefined) {
        removed.push({ kind: BIDI_CONTROL.test(raw) ? 'bidi-control' : 'ignorable', span, codePoint: raw.codePointAt(0)! });
        continue;
      }
      const text = raw.normalize('NFKC');
      cost.work += raw.length;
      if (text !== raw && FRAGILE.test(raw + text)) return stop('ambiguous-normalisation', span);
      const exact = text === source.slice(span.start, span.end);
      if (exact && open && open.span.end === span.start) {
        open.span.end = span.end;
        open.text += text;
        continue;
      }
      const piece: Piece = { kind: segment.kind, span, text, exact };
      open = exact ? piece : undefined;
      pieces.push(piece);
    }
  }
  const text = pieces.map((piece) => piece.text).join('');
  if ((text === '' && removed.length > 0) || LONG_MARK_RUN.test(text)) return stop('ambiguous-normalisation', word.span);
  cost.work += text.length;
  if (text.normalize('NFKC') !== text) return stop('ambiguous-normalisation', word.span);
  return { kind: 'word', role: word.role, span: { ...word.span }, text, pieces, removed };
}

/** Lex `source` and give the comparison view of its words, in source order. */
export function comparisonView(source: string): ComparisonView | ViewUnresolved {
  const lexed = lex(source);
  if (lexed.kind === 'unresolved') return { kind: 'unresolved', reason: lexed.reason, span: { ...lexed.span } };
  const cost = { work: lexed.work };
  const words: ComparisonWord[] = [];
  for (const token of lexed.tokens) {
    if (token.kind !== 'word') continue;
    const word = compareWord(source, token, cost);
    if (word.kind === 'unresolved') return word;
    words.push(word);
  }
  return { kind: 'view', words, work: cost.work };
}
