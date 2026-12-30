/**
 * Redirections are read behind the command they belong to, wherever a statement
 * can begin: shapes x commands x places, part 4 of 4.
 */
import { expect, it } from '@jest/globals';
import { COMMANDS, PLACES, SHAPES } from './fixtures/redirections.js';
import { comparePlaces } from './fixtures/redirection-checks.js';

const PART = PLACES.slice(23, 30);

it(`keeps the decision and every signal at: ${PART.map(([name]) => name).join(', ')}`, () => {
  const c = comparePlaces(23, 30);
  expect(c.weaker).toEqual([]);
  expect(c.count).toBe(PART.length * COMMANDS.length * SHAPES.length);
  expect(c.stopped).toBeGreaterThan(c.count / 3);
}, 240_000);
