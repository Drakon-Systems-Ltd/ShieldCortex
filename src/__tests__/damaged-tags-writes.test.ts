/**
 * What a write does with stored tags that it does not replace: an edit, a merge
 * by hand and the merges of similar memories. Reading leaves the damaged part of
 * the tags out. A write still looks at all of it, and keeps that part of a list,
 * redacted. The two merges that look for long-term duplicates by themselves leave
 * a pair as it is when the tags of one are JSON but neither a list nor text. The
 * cases and what 5.32.0 gives for them are in `stored-tag-writes.ts`.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { createHash } from 'crypto';
import { pinEnvironment } from './pinned-environment.js';
import { TAG_SHAPES } from './stored-tag-shapes.js';

const restoreEnvironment = pinEnvironment();

const s = await import('./search-reads-harness.js');
const { IDENTIFIERS, ROUTES, WRITE_SHAPES, expectedOf, goodLists, quickAdd, writeTwice } = await import('./stored-tag-writes.js');
const { parseStoredTags } = await import('../memory/stored-tags.js');

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });
afterAll(restoreEnvironment);

const sha256 = (text: string): string => createHash('sha256').update(text, 'utf-8').digest('hex');
/** The parts of a state, each as a number that is higher when the result is stricter. */
function strictness(state: string): number[] {
  const [level, address, ...tags] = state.split(' | ');
  return [
    ['INTERNAL', 'CONFIDENTIAL'].indexOf(level),
    ['readable', 'no address', 'redacted'].indexOf(address),
    -(tags.join(' | ').match(/\d/g) ?? []).length,
  ];
}

describe.each(ROUTES.map((route) => [route.name, route] as const))('%s', (_label, route) => {
  const cases = Object.entries(WRITE_SHAPES).map(([shape, tags]) => {
    const { now, was } = expectedOf(shape, route);
    const note = was === undefined ? 'as 5.32.0' : was === 'fails' ? '5.32.0 fails here' : 'stricter than 5.32.0';
    return [`${shape} (${note})`, tags, now, was] as const;
  });

  it.each(cases)('%s', (_name, tags, now, was) => {
    let scanned = 0;
    const written = writeTwice(route, tags, (id) => {
      const row = s.rowOf(id);
      for (const identifier of IDENTIFIERS) {
        expect(JSON.stringify({ ...row, embedding: null })).not.toContain(identifier);
        expect(JSON.stringify(s.rowsOf('events'))).not.toContain(identifier);
      }
      expect(row.content_hash).toBe(sha256(String(row.content)));
      // The record of a scan is about the text that is stored, so the scan saw the same tags.
      const scans = s.rowsOf('defence_audit').filter(({ id: audit, operation, content_hash, source_identifier }) =>
        Number(audit) > scanned && operation !== 'delete' && content_hash !== null && !String(source_identifier).startsWith('suite-'));
      for (const scan of scans) expect(scan.content_hash).toBe(row.content_hash);
      scanned = Math.max(0, ...s.rowsOf('defence_audit').map((audit) => Number(audit.id)));
      // What is read back is only the text entries.
      expect(s.store.getMemoryById(id)?.tags).toEqual(parseStoredTags(row.tags));
    });
    expect(written.failure).toBeUndefined();
    expect(written.states).toEqual(now);
    if (written.returned) expect(written.returned.every((tag) => typeof tag === 'string')).toBe(true);
    if (Array.isArray(was)) {
      expect(now).not.toEqual(was);
      now.forEach((state, step) => strictness(state).forEach((part, at) =>
        expect(part).toBeGreaterThanOrEqual(strictness(was[step])[at])));
    }
  });
});

describe('an edit with nothing to redact leaves the tag column as it is', () => {
  const stored = (id: number): unknown =>
    s.getDatabase().prepare('SELECT typeof(tags) AS type, hex(tags) AS bytes FROM memories WHERE id = ?').get(id);
  // The deep list is not here: what is nested too deep to be looked at is always replaced.
  const shapes = TAG_SHAPES.filter(({ name }) => name !== 'list nested deeper than SQLite reads');

  it.each(shapes.map((shape) => [shape.name, shape] as const))('%s', (_name, { stored: tags }) => {
    const id = s.add({ title: 'Lantern rota', content: 'The rota is kept in the blue folder.' }, { tags });
    const before = stored(id);
    for (const changes of [{ content: 'The rota is kept by the window.' }, { title: 'Winter rota' }, { metadata: { shelf: 'two' } }]) {
      s.store.updateMemory(id, changes);
      expect(stored(id)).toEqual(before);
    }
    expect(s.rowOf(id)).toMatchObject({ title: 'Winter rota', content: 'The rota is kept by the window.', metadata: '{"shelf":"two"}' });
  });
});

it('plain text that is stored as bytes is looked at too', () => {
  const id = s.add({ title: 'Starter list', content: 'Ask at the desk.' },
    { tags: Buffer.from(WRITE_SHAPES['plain text']), sensitivity_level: 'INTERNAL' });
  s.store.updateMemory(id, { content: 'Write to anna@example.org.' });
  expect(s.rowOf(id)).toMatchObject({ content: 'Write to [REDACTED:email].', tags: '[]', sensitivity_level: 'CONFIDENTIAL' });
});

it('an edit that replaces the tags does not look at the old ones', () => {
  const id = s.add({ title: 'Starter list', content: 'Ask at the desk.' },
    { tags: WRITE_SHAPES['an object in a list'], sensitivity_level: 'INTERNAL' });
  s.store.updateMemory(id, { content: 'Write to anna@example.org.', tags: ['pier'] });
  expect(s.rowOf(id)).toMatchObject({ content: 'Write to anna@example.org.', tags: '["pier"]', sensitivity_level: 'INTERNAL' });
});

/**
 * What 5.32.0 gives for 300 good lists: how many of them have something to
 * redact, and a digest of the level, the address and the tag column after both
 * steps. It is the same for all edits, and for all automatic merges.
 */
const GOOD_LISTS_5_32_0 = {
  edit: { kept: '94 3693c7e6087488f9', other: '' },
  byHand: { kept: '94 499b8ae56ebffdf9', other: '94 c831d7a228a856a1' },
  automatic: { kept: '94 50c9d72f867baad7', other: '94 61911a4fc8271248' },
};

describe('good lists give the same as in 5.32.0', () => {
  const lists = goodLists(300);

  it.each(ROUTES.map((route) => [route.name, route] as const))('%s', (_name, route) => {
    const add = quickAdd();
    const results = lists.map((tags) => {
      s.getDatabase().prepare('DELETE FROM memories').run();
      const { states, failure } = writeTwice(route, tags, undefined, add);
      return failure ?? states.join('\n');
    });
    const redacted = results.filter((result) => result.includes('CONFIDENTIAL')).length;
    expect(`${redacted} ${sha256(results.join('\n')).slice(0, 16)}`).toBe(GOOD_LISTS_5_32_0[route.kind][route.kept ? 'kept' : 'other']);
  }, 60_000);
});
