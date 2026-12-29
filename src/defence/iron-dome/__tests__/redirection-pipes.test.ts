/**
 * Redirections are read behind the command they belong to, at a shell that
 * stands between two pipes: every shape without assignments in front of each of
 * its words.
 */
import { expect, it } from '@jest/globals';
import { PIPED_SHELL } from './fixtures/redirections.js';
import { BARE_SHAPES, compareWords, wordStarts } from './fixtures/redirection-checks.js';

it('keeps the decision and every signal', () => {
  const c = compareWords([''], [PIPED_SHELL]);
  expect(c.stopped).toBe(c.count);
  expect(c.count).toBe(wordStarts(PIPED_SHELL[1]).length * BARE_SHAPES.length);
  expect(c.weaker).toEqual([]);
}, 240_000);
