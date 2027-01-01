/**
 * The readings of a text whose lines are joined (`lineJoins`): which joins go, which
 * lines are marked, and where each reading has a line break. `~` stands for a line feed in the
 * tables. Nothing here is run.
 */
import { describe, expect, it } from '@jest/globals';
import { lineJoins } from '../line-joins.js';

const lines = (t: string): string => t.replace(/~/g, '\n');
/** The texts of all readings, from reading 0 on. */
const readings = (t: string): string[] => {
  const joins = lineJoins(lines(t));
  return joins ? Array.from({ length: joins.most + 1 }, (_, m) => joins.reading(m).text.replace(/\n/g, '~')) : [];
};

describe('a line join goes', () => {
  it.each([
    ['between words', 'a \\~ b', 'a  b'],
    ['inside a word', 'a\\~b', 'ab'],
    ['several in a row', 'a \\~\\~\\~b', 'a b'],
    ['at the end of the text', 'a \\~', 'a '],
    ['behind two backslashes', 'a \\\\\\~b', 'a \\\\b'],
    ['in double quotes', 'x "a \\~ b"', 'x "a  b"'],
    ["in '…'", "x 'a \\~ b'", "x 'a  b'"],
    ['in backticks', 'x `a \\~ b`', 'x `a  b`'],
    ['in $( )', 'x "$(a \\~ b)"', 'x "$(a  b)"'],
    ['in a here-document', 'bash <<E~a \\~ b~E', 'bash <<E~a  b~E'],
    ['in a here-document with a quoted end word', "bash <<'E'~a \\~ b~E", "bash <<'E'~a  b~E"],
    ['in front of a line that is not joined', 'a \\~b~c \\~d', 'a b~c d'],
    ['behind an address', 'x https://a.example/b \\~c', 'x https://a.example/b c'],
    ['in front of a # on the last line of the chain', 'a \\~# b~c', 'a # b~c'],
  ])('%s, and there is one reading', (_name, text, expected) => {
    expect(readings(text)).toEqual([expected]);
  });
});

describe('the line behind a marked line is a line of its own in one reading', () => {
  it.each<[string, string, string[]]>([
    ['a comment', 'a # b \\~c', ['a # b c', 'a # b ~c']],
    ['a # anywhere in the line', 'a "b#" \\~c', ['a "b#" c', 'a "b#" ~c']],
    ['a comment of another language', 'a // b \\~c', ['a // b c', 'a // b ~c']],
    ['// inside a word', 'a//b \\~c', ['a//b c', 'a//b ~c']],
    ['// at the start of the text', '// b \\~c', ['// b c', '// b ~c']],
    ['three backslashes', '# a \\\\\\~b', ['# a \\\\b', '# a \\\\~b']],
    ['an even run of backslashes', 'a \\\\~b', ['a b', 'a \\\\~b']],
    ['four backslashes', 'a \\\\\\\\~b', ['a \\\\b', 'a \\\\\\\\~b']],
    ['only backslashes', '\\\\~b', ['b', '\\\\~b']],
    ['a line in front of an end word', "cat <<'E'~a \\~E~b", ["cat <<'E'~a E~b", "cat <<'E'~a ~E~b"]],
    ['the same behind tabs', "cat <<-'E'~a \\~\t\tE~b", ["cat <<-'E'~a \t\tE~b", "cat <<-'E'~a ~\t\tE~b"]],
    ['the same with more behind the end word', 'x=$(cat <<E~a \\~E)', ['x=$(cat <<E~a E)', 'x=$(cat <<E~a ~E)']],
    ['an end word that is longer than another one', 'cat <<EO <<E~a \\~EOF', ['cat <<EO <<E~a EOF', 'cat <<EO <<E~a ~EOF']],
    ['an empty end word', "cat <<''~a \\~~b", ["cat <<''~a ~b", "cat <<''~a ~~b"]],
    ['an empty end word at the end of the text', 'cat <<""~a \\~', ['cat <<""~a ', 'cat <<""~a ~']],
  ])('%s', (_name, text, expected) => {
    expect(readings(text)).toEqual(expected);
  });

  it.each([
    ['in single quotes', "'E F'"], ['in double quotes', '"E F"'], ['in quotes behind a blank', "' E'"], ["as $'…'", "$'E'"], ['as $"…"', '$"E"'], ['with a backslash', '\\E'],
    ['in pieces', "E'F'"], ["in '…' in '…'", "'\\''E'\\''"], ['over two lines', 'E\\~F'], ['in double quotes over two lines', '"E\\~F"'], ['behind a blank and a join', ' \\~E'],
  ])('the end word %s', (_name, word) => {
    const start = lines(word).replace(/\\\n/g, '').replace(/^ (?=E)/, '').replace(/["'\\$]/g, '');
    const text = `cat <<${word}~a \\~${start}~b`;
    expect(readings(text).some(t => t.includes(`~a ~${start}~`))).toBe(true);
    expect(readings(text.replace(`\\~${start}~b`, '\\~G~b')).some(t => t.includes('~a ~G~'))).toBe(false);
  });

  it('an operator over two lines has an end word too', () => {
    expect(readings('cat <\\~<E~a \\~E')).toEqual(['cat <<E~a E', 'cat <<E~a ~E']);
    expect(readings('cat <<<E~a \\~E')).toEqual(['cat <<<E~a E']);
    expect(readings('cat <<<E~a \\~~b')).toEqual(['cat <<<E~a ~b']);
  });

  it('a line that starts with the shorter of two end words', () => {
    expect(readings('cat <<EOF <<E~a \\~EZ')).toEqual(['cat <<EOF <<E~a EZ', 'cat <<EOF <<E~a ~EZ']);
  });
});

describe('the marked lines of a chain', () => {
  it('are numbered in each chain, and one of them has a line of its own behind it at a time', () => {
    expect(readings('#a \\~b \\~#c \\~d~e~#f \\~g')).toEqual(['#a b #c d~e~#f g', '#a ~b #c d~e~#f ~g', '#a b #c ~d~e~#f g']);
  });

  it('all have one in the reading `every`, and a # or // inside a word has none there', () => {
    const every = (t: string): string => lineJoins(lines(t))!.reading('every').text.replace(/\n/g, '~');
    expect(every('#a \\~b \\~c;#d \\~e\\\\~f \\~g')).toBe('#a ~b c;#d ~e\\\\~f g');
    expect(every('a// b \\~c // d \\~e')).toBe('a// b c // d ~e');
    expect(every("cat <<'E'~x#y \\~z \\~E~b")).toBe("cat <<'E'~x#y z ~E~b");
    expect(every('a \\~b')).toBe('a b');
  });

  it('all have one in the reading `all`, inside a word too', () => {
    const all = (t: string): string => lineJoins(lines(t))!.reading('all').text.replace(/\n/g, '~');
    expect(all('(#a \\~b \\~c;#d \\~e\\\\~f#g \\~h')).toBe('(#a ~b c;#d ~e\\\\~f#g ~h');
    expect(all('a// b \\~c // d \\~e')).toBe('a// b ~c // d ~e');
    expect(all('a \\~b')).toBe('a b');
  });

  it('a reading above the number of them is reading 0', () => {
    const joins = lineJoins('#a \\\nb')!;
    expect(joins.most).toBe(1);
    expect(joins.reading(5)).toEqual(joins.reading(0));
  });
});

describe('a text without a join has no readings', () => {
  it.each(['', 'a', 'a~b', 'a \\ b', '\\', '~', 'a \\\\ ~b', 'a \\\r~b'])('%j', text => {
    expect(lineJoins(lines(text))).toBeUndefined();
  });
});

describe('the lines of the joins', () => {
  it('are those of the text of the reading', () => {
    expect(lineJoins(lines('a~b \\~ c \\~ d~e~f \\~ g'))!.reading(0)).toEqual({ text: lines('a~b  c  d~e~f  g'), joins: [2, 2, 4] });
    expect(lineJoins(lines('a~#b \\~ c \\~ d'))!.reading(1)).toEqual({ text: lines('a~#b ~ c  d'), joins: [3] });
    expect(lineJoins(lines('a \\~b # \\~c \\~d'))!.reading('every')).toEqual({ text: lines('a b # ~c d'), joins: [1, 2] });
  });
});

describe('a text of many lines is read in one pass', () => {
  const N = 200_000;
  const fill = (part: string): string => lines(part).repeat(Math.ceil(N / part.length)).slice(0, N);
  const cpu = (text: string): number => Math.min(...[1, 2, 3].map(() => {
    const start = process.cpuUsage();
    const joins = lineJoins(text)!;
    joins.reading(0);
    joins.reading('every');
    joins.reading(joins.most);
    const { user, system } = process.cpuUsage(start);
    return (user + system) / 1000;
  }));

  it.each(['a \\~', '\\', '\\\\~', '\\~', '# \\~', '// \\~', '/', '\t', "<<'", '<<"', '<<', '<<E ', '<< ', "<<'E'~a \\~E~", '<<\\~', "<<' \\~", '\t\\~'])('of %j', part => {
    expect(cpu(`${fill(part)}\\\n`)).toBeLessThan(1_000);
  });

  it('thousands of end words and lines that nearly start with one', () => {
    const words = Array.from({ length: 10_000 }, (_, i) => `cat <<E${'x'.repeat(i % 7)}${i}\n`).join('');
    expect(cpu(words + 'Exxx \\\n'.repeat(15_000))).toBeLessThan(1_000);
    expect(cpu(`cat <<${'x'.repeat(N / 2)}\n${'xxxxxxxx \\\n'.repeat(10_000)}`)).toBeLessThan(1_000);
  });
});
