/**
 * Redirections are read behind the command they belong to, between its words and
 * behind a wrapper: shapes x commands x words, part 2 of 2.
 */
import { expect, it } from '@jest/globals';
import { COMMANDS } from './fixtures/redirections.js';
import { BARE_SHAPES, compareWords, wordStarts, WRAPPERS } from './fixtures/redirection-checks.js';

const PART = WRAPPERS.slice(3, 7);

it(`keeps the decision and every signal between the words, behind: ${PART.map(w => w.trim() || 'no wrapper').join(', ')}`, () => {
  const c = compareWords(PART);
  expect(c.weaker).toEqual([]);
  const words = PART.flatMap(w => COMMANDS.map(([, command]) => wordStarts(w + command).length)).reduce((a, b) => a + b, 0);
  expect(c.count).toBe(words * BARE_SHAPES.length);
  expect(c.stopped).toBeGreaterThan(c.count / 3);
}, 240_000);
