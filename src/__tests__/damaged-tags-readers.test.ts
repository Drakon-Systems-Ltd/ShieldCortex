/**
 * One memory whose stored tags have the given shape, beside one with good tags.
 * The good one is always found and linked, and the other one is found by the
 * tags that can still be read.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { pinEnvironment } from './pinned-environment.js';
import { SHARED_TAG, TAG_SHAPES, type TagShape } from './stored-tag-shapes.js';

const restoreEnvironment = pinEnvironment();
const s = await import('./search-reads-harness.js');

const NO_VECTOR = { embedding: null };
const GOOD_TAGS = JSON.stringify([SHARED_TAG]);
const EACH_SHAPE = TAG_SHAPES.map((shape) => [shape.name, shape] as const);
const sorted = (ids: number[]): number[] => [...ids].sort((a, b) => a - b);

const addGood = (columns: Record<string, unknown> = {}): number =>
  s.add({ title: 'Lantern rota for the pier', content: 'The lantern rota for the pier is kept in the blue folder.' },
    { tags: GOOD_TAGS, ...columns });
const addOther = (stored: TagShape['stored'], columns: Record<string, unknown> = {}): number =>
  s.add({ title: 'Lantern rota for winter', content: 'A second lantern rota lists the winter evenings by name.' },
    { tags: stored, ...columns });

type Found = Array<{ id: number; tags: string[] }>;
/** Recall by a caller, which must succeed: a query that fails would otherwise look like one without results. */
async function recalled(input: Parameters<typeof s.recall>[0]): Promise<Found> {
  const result = await s.recall({ source: { type: 'cli', identifier: 'peer' }, ...input });
  expect(result.error).toBeUndefined();
  expect(result.success).toBe(true);
  return (result.memories ?? []) as Found;
}
const recall = async (input: Parameters<typeof s.recall>[0]): Promise<number[]> => sorted(s.ids(await recalled(input)));

/** What a search for the shared tag gives: each memory that has it, with the tags that can be read. */
const tagsById = (found: Found): Map<number, string[]> => new Map(found.map(({ id, tags }) => [id, tags]));
const withSharedTag = (good: number, other: number, kept: string[]): Map<number, string[]> =>
  new Map([[good, [SHARED_TAG]], ...(kept.includes(SHARED_TAG) ? [[other, kept] as const] : [])]);

/** Save a memory with the shared tag. Returns the strength of its link to each memory that it links to. */
function linksOfNewMemory(): Map<number, number> {
  const { id } = s.store.addMemory({
    type: 'long_term', category: 'note', project: s.PROJECT, tags: [SHARED_TAG],
    title: 'Quay painting plan', content: 'Repaint the quay railings in spring before visitors arrive.',
  }, undefined, { type: 'user', identifier: 'suite-links' }, { sourceAttested: true });
  const rows = s.getDatabase().prepare('SELECT target_id, strength FROM memory_links WHERE source_id = ?').all(id) as
    Array<{ target_id: number; strength: number }>;
  return new Map(rows.map((row) => [row.target_id, row.strength]));
}

const logged = (): string => JSON.stringify([console.error, console.warn]
  .flatMap((log) => (log as unknown as { mock: { calls: unknown[][] } }).mock.calls.map((call) => call.map(String))));

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });
afterAll(restoreEnvironment);

describe('a filter on tags', () => {
  it.each(EACH_SHAPE)('the text search finds the good memory beside: %s', async (_name, { stored, kept }) => {
    const good = addGood(NO_VECTOR);
    const other = addOther(stored, NO_VECTOR);
    expect(tagsById(await recalled({ query: 'lantern rota', tags: [SHARED_TAG] }))).toEqual(withSharedTag(good, other, kept));
  });

  it.each(EACH_SHAPE)('the similarity step finds it beside: %s', async (_name, { stored, kept }) => {
    const good = addGood();
    const other = addOther(stored);
    const found = await s.store.recallWithEmbeddings('zanzibar7731', {
      existingResults: [], filters: { query: 'zanzibar7731', project: s.PROJECT, tags: [SHARED_TAG] },
    });
    expect(tagsById(found)).toEqual(withSharedTag(good, other, kept));
    expect(logged()).not.toContain('Embedding fallback failed');
  });
});

describe('links by tag', () => {
  it.each(EACH_SHAPE)('a new memory is linked to the good one beside: %s', (_name, { stored, kept }) => {
    const good = addGood(NO_VECTOR);
    const other = addOther(stored, NO_VECTOR);
    const links = linksOfNewMemory();
    expect(links.get(good)).toBeCloseTo(0.5);
    expect(links.has(other)).toBe(kept.includes(SHARED_TAG));
    if (kept.includes(SHARED_TAG)) expect(links.get(other)).toBeCloseTo(0.5);
    expect(logged()).not.toContain('Auto-link failed');
  });
});

describe('a memory that is loaded has a list of text as its tags', () => {
  it.each([
    ['with vectors', {}],
    ['without vectors', NO_VECTOR],
  ])('recall without tags finds both memories, %s', async (_label, columns) => {
    for (const { stored } of TAG_SHAPES) {
      s.getDatabase().prepare('DELETE FROM memories').run();
      const good = addGood(columns);
      const other = addOther(stored, columns);
      expect(await recall({ query: 'lantern rota' })).toEqual([good, other]);
    }
  });

  it.each(EACH_SHAPE)('recall with tags, when every memory also has a vector: %s', async (_name, { stored, kept }) => {
    const good = addGood();
    const other = addOther(stored);
    expect(tagsById(await recalled({ query: 'lantern rota', tags: [SHARED_TAG] }))).toEqual(withSharedTag(good, other, kept));
  });

  it.each(EACH_SHAPE)('getMemoryById: %s', (_name, { stored, kept }) => {
    expect(s.store.getMemoryById(addOther(stored))?.tags).toEqual(kept);
  });

  it.each(EACH_SHAPE)('its own links can be looked up: %s', (_name, { stored, kept }) => {
    const good = addGood(NO_VECTOR);
    const other = s.store.getMemoryById(addOther(stored, NO_VECTOR));
    const targets = s.store.detectRelationships(other!, 5).map((link) => link.targetId);
    if (kept.includes(SHARED_TAG)) expect(targets).toContain(good);
  });

  it('it is linked to a memory on another subject only by a tag that can be read', () => {
    const good = addGood(NO_VECTOR);
    const linked = (stored: string): boolean => {
      const id = s.add({ title: 'Bakery hours', content: 'Fresh bread comes at seven every market day.' }, { ...NO_VECTOR, tags: stored });
      return s.store.detectRelationships(s.store.getMemoryById(id)!, 5).some((link) => link.targetId === good);
    };
    expect(linked('[5,{"tag":"harbour"}]')).toBe(false);
    expect(linked('["harbour",5]')).toBe(true);
  });
});

describe('the order of what recall returns', () => {
  const GOOD = JSON.stringify([SHARED_TAG, 'boats']);
  const DAMAGED = [
    JSON.stringify([SHARED_TAG, 5]),
    TAG_SHAPES.find(({ name }) => name === 'list nested deeper than SQLite reads')!.stored,
  ];
  // The first memory has good tags in every row, and each list holds the shared tag.
  const TAGS: Array<[string, Array<TagShape['stored']>]> = [
    ['good tags', [GOOD, GOOD, GOOD, GOOD]],
    ['good and damaged tags', [GOOD, DAMAGED[0], GOOD, DAMAGED[1]]],
  ];
  const FILTERS: Array<[string, { tags?: string[] }]> = [['with', { tags: [SHARED_TAG] }], ['without', {}]];
  const EACH_ORDER = TAGS.flatMap(([label, tags]) => FILTERS.map(([word, filter]) => [label, word, filter, tags] as const));

  it.each(EACH_ORDER)('%s, %s a filter on tags: the closest text first', async (_label, _word, filter, tags) => {
    // The more other words there are around the words of the query, the lower the text match.
    const extra = [24, 4, 16, 0];
    const words = 'the winter evenings are listed by name in a blue folder that hangs beside the old door of the quay office near the pier'.split(' ');
    const added = extra.map((count, at) => s.add(
      { title: `Lantern rota ${at}`, content: ['Lantern rota', ...words.slice(0, count)].join(' ') },
      { ...NO_VECTOR, tags: tags[at] },
    ));
    expect(s.ids(await recalled({ query: 'lantern rota', ...filter }))).toEqual([added[3], added[1], added[2], added[0]]);
  });

  it.each(EACH_ORDER)('%s, %s a filter on tags: the closest vector first', async (_label, _word, filter, tags) => {
    // A vector with more parts turned around is further from the one of the query.
    const turned = [60, 10, 90, 30];
    const added = turned.map((count, at) => s.add(
      { title: `Note ${at}`, content: ['Bakery hours.', 'Painting plan.', 'Boat repairs.', 'Garden tools.'][at] },
      { embedding: Buffer.from(s.VECTOR.map((part, index) => (index < count ? -part : part)).buffer), tags: tags[at] },
    ));
    const found = await s.store.recallWithEmbeddings('zanzibar7731', {
      existingResults: [], filters: { query: 'zanzibar7731', project: s.PROJECT, ...filter },
    });
    expect(s.ids(found)).toEqual([added[1], added[3], added[0], added[2]]);
  });
});
