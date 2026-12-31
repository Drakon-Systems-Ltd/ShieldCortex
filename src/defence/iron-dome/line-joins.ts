/**
 * The readings of a text whose lines are joined: a backslash with a line feed right
 * behind it goes, and the two lines are one.
 *
 * Lines that follow each other in this way are a chain. No quote, comment or
 * here-document is looked for here, so a line where the join may not be one is marked:
 *
 *   - it holds a `#`, or a `//` that isn't directly behind a `:`: a comment ends at its
 *     line break;
 *   - it ends in an even run of backslashes: an escaped backslash joins nothing, but a
 *     program that is given the text can take one half of them away first;
 *   - the next line starts with the end word of a here-document: that line can be its end.
 *
 * Reading 0 has no joins at all. In reading `m` the line behind the m-th marked line of
 * each chain is a line of its own. A command in a chain starts where the chain starts, or
 * behind a comment: the first is in reading 0, the second in one of the others. In the
 * reading `every` the line behind each marked line is a line of its own, unless the line
 * is marked only for a `#` or `//` inside a word, and in the reading `all` without that
 * exception: they are for a call with several chains or several texts, each with its own
 * comments. A `#` behind a bracket, `&` or `|` can be a comment or a part of a word.
 * A backslash in front of CR LF joins nothing.
 *
 * The readings are only judged by the rules, beside the text as it is written, and never
 * run.
 */

export interface JoinedText {
  text: string;
  /** For each join that is gone, in order, the number of its line in `text`. */
  joins: number[];
}

export interface LineJoins {
  /** The largest number of marked lines in one chain. */
  most: number;
  /** One reading. A chain with fewer than `m` marked lines has none of its joins there. */
  reading: (m: number | 'every' | 'all') => JoinedText;
}

interface Join {
  /** The last backslash of the line, and the index behind its line feed. */
  slash: number;
  to: number;
  even: boolean;
  /** Its number among the marked lines of the chain, or 0. */
  marked: number;
  /** Whether it is marked for more than a `#` or `//` inside a word. */
  ends: boolean;
}

/** The joins of `text`, or undefined when it has none. */
export function lineJoins(text: string): LineJoins | undefined {
  if (!text.includes('\\\n')) return undefined;
  const joins: Join[] = [];
  const startsWithEnd = endWordTest(text);
  let most = 0;
  let marked = 0;                                        // in this chain
  let start = 0;                                         // of the line
  let last = -1;                                         // the join in front of this line ends here
  for (let nl = text.indexOf('\n'); nl >= 0; start = nl + 1, nl = text.indexOf('\n', start)) {
    let from = nl;
    while (from > start && text[from - 1] === '\\') from--;
    if (from === nl) continue;
    if (last !== start) marked = 0;
    last = nl + 1;
    const even = (nl - from) % 2 === 0;
    const line = text.slice(start, from);
    const ends = even || startsWithEnd(last) || /(?:^|[\s;])(?:#|\/\/)/.test(line);
    const mark = ends || /#|(?<!:)\/\//.test(line);
    if (mark) most = Math.max(most, ++marked);
    joins.push({ slash: nl - 1, to: last, even, marked: mark ? marked : 0, ends });
  }
  return {
    most,
    reading: m => {
      const parts: string[] = [];
      const numbers: number[] = [];
      let at = 0;
      let line = 1;
      for (const j of joins) {
        const kept = m === 'every' ? j.ends : m === 'all' ? j.marked > 0 : m > 0 && j.marked === m;
        if (kept && j.even) continue;
        const part = text.slice(at, j.even ? j.slash - 1 : j.slash);
        parts.push(part);
        // The line break of a kept join stays, without the backslash in front of it.
        at = kept ? j.to - 1 : j.to;
        for (let k = part.indexOf('\n'); k >= 0; k = part.indexOf('\n', k + 1)) line++;
        if (!kept) numbers.push(line);
      }
      parts.push(text.slice(at));
      return { text: parts.join(''), joins: numbers };
    },
  };
}

/** Whether the line at an index, behind its tabs, starts with a word that stands behind a
 *  `<<` in `text`, without the quotes, backslashes and `$` of that word. The operators
 *  are looked for with the lines joined too, so that one over two lines is found. */
function endWordTest(text: string): (at: number) => boolean {
  const words = new Set<string>();
  for (const t of new Set([text, text.replace(/\\\n/g, ''), text.replace(/\\\\?\n/g, '')])) {
    for (const m of t.matchAll(/(?<!<)<<(?!<)-?[ \t]*(?=([^ \t\n;|&()<>]*))\$?(?:'([^'\n]*)'|"([^"\n]*)")?/g)) {
      const bare = (word = ''): string => word.replace(/["'\\$]/g, '');
      words.add(bare(m[1]) || bare(m[2] ?? m[3]));
    }
  }
  // An empty end word ends its document at an empty line.
  const empty = words.delete('');
  // In order, and without a word that starts with another one: the only word a line can
  // start with is then the last one that isn't behind it.
  const sorted: string[] = [];
  for (const word of [...words].sort()) if (sorted.length === 0 || !word.startsWith(sorted[sorted.length - 1]!)) sorted.push(word);
  return at => {
    while (text[at] === '\t') at++;
    if (empty && (at === text.length || text[at] === '\n')) return true;
    if (sorted.length === 0) return false;
    const end = text.indexOf('\n', at);
    const line = text.slice(at, end < 0 ? undefined : end);
    let low = 0;
    let high = sorted.length;
    while (low < high) {
      const middle = (low + high) >> 1;
      if (sorted[middle]! <= line) low = middle + 1;
      else high = middle;
    }
    return low > 0 && line.startsWith(sorted[low - 1]!);
  };
}
