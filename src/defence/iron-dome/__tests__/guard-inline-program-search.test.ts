/**
 * The search for inline programs (`python3 -c '…'`, `node -e '…'`, …) looks at
 * each character of a text a fixed number of times. The work is counted, not
 * clocked. The programs it finds, and what is masked with them, are spelled out.
 *
 * Nothing here is executed: inputs are classifier data only.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import { __inlineProgramSearchForTest as search } from '../tool-action-guard.js';

afterEach(() => { delete search.looked; });

function charactersLookedAt(text: string): number {
  let sum = 0;
  search.looked = n => { sum += n; };
  search.regions(text);
  delete search.looked;
  return sum;
}

/** Each program found: its language and its text. */
const programs = (text: string): string[] =>
  search.regions(text).map(r => `${r.lang}:${text.slice(r.start, r.end)}`);

describe('the search for inline programs grows with the text', () => {
  const shapes: Array<[string, (n: number) => string]> = [
    ['separators without spaces', n => `node -e 1\n${'a;b(c|d&'.repeat(n)}`],
    ['separators and slashes without spaces', n => `node -e 1\n${';/x'.repeat(n)}`],
    ['a long path before each name', n => `node -e 1\n${`${'/x'.repeat(50)}/node -v `.repeat(n / 50)}`],
    ['one long path before the name', n => `${'/x'.repeat(n)}/node -e 1`],
    ['a long path that no command starts', n => `node -e '1'${'/x'.repeat(n)}/node -e 1`],
    ['names without spaces', n => `node -e 1\n${'node;/python3/'.repeat(n)}`],
    ['names that are flags', n => `node -e 1\n${'node -node '.repeat(n)}`],
    ['a name and a long flag', n => `node -e 1\nnode -${'x'.repeat(n)}`],
    ['a name and long whitespace', n => `node -e 1\nnode${' '.repeat(n)}-v `],
    ['many programs', n => `python3 -c 'x' ; `.repeat(n)],
  ];
  it.each(shapes)('%s', (_name, shape) => {
    const [once, twice] = [shape(4000), shape(8000)];
    const work = charactersLookedAt(once);
    expect(work).toBeGreaterThanOrEqual(once.length);
    expect(work).toBeLessThanOrEqual(4 * once.length);
    expect(charactersLookedAt(twice) / work).toBeLessThan(2.1);
  });

  it('does not search a text without a program flag', () => {
    expect(charactersLookedAt('node --version; '.repeat(100))).toBe(0);
  });
});

describe('the inline programs found', () => {
  it.each<[string, string[]]>([
    [`python3 -c 'print(1)'`, ['python:print(1)']],
    [`/usr/bin/python3.11 -c "print(\\"a\\")" x`, ['python:print(\\"a\\")']],
    ['node -e 1+1; ls\nls', ['node:1+1; ls']],
    [`a;/opt/node -p '1'`, ['node:1']],
    [`a;b/node -p '1'`, ['node:1']],
    [`(perl -ne 'x')|ruby -e 'y'&php -r 'z'`, ['perl:x', 'ruby:y', 'php:z']],
    [`nodejs --eval 'x'`, ['node:x']],
    [`node\u00a0-e\u2028'x'`, ['node:x']],
    [`ls\rnode\f-e 'x'`, ['node:x']],
    [`python3 -c 'open`, ['python:open']],
    [`python3 -c '`, ['python:']],
    // The first flag decides.
    [`python3 -u -c 'x'`, []],
    // A name inside a longer word is no command.
    [`mynode -e 'x'`, []],
    [`"node -e 'x'`, []],
    // No program after the flag, or no space.
    ['node -e', []],
    [`node -e'x'`, []],
  ])('%j', (text, expected) => {
    expect(programs(text)).toEqual(expected);
  });

  it('starts a command only after what was already read', () => {
    // The path after a program's quote is still that program's word.
    expect(programs(`node -e 'x'/bin/node -e 'y'`)).toEqual(['node:x']);
    expect(programs(`node -e 'x';/bin/node -e 'y'`)).toEqual(['node:x', 'node:y']);
    // The word after a flag that names no program is that flag's.
    expect(programs(`node -v node -e 'y'`)).toEqual([]);
    expect(programs(`node -v /bin/node -e 'y'`)).toEqual([]);
    expect(programs(`node -v a;/bin/node -e 'y'`)).toEqual(['node:y']);
  });

  it('tells which programs can reach a shell, and masks only the others', () => {
    const text = `python3 -c 'a b' ; python3 -c 'os.system("x")' ; node -e "c" ; ls`;
    expect(search.regions(text).map(r => r.hasSink)).toEqual([false, true, false]);
    expect(search.masked(text)).toBe(`python3 -c '   ' ; python3 -c 'os.system("x")' ; node -e " " ; ls`);
    expect(search.masked('ls -c x')).toBe('ls -c x');
  });
});
