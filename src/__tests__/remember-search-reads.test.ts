/**
 * The search for similar memories before a save only reads: the memories it
 * finds stay as they are, in every column. The query has a fixed vector, as an
 * embedding model gives for related texts, so the search finds the stored
 * memories without an equal word for every word.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';

process.env.SHIELDCORTEX_SKIP_EMBEDDINGS = '1';
const VECTOR = new Float32Array(384).fill(0.05);
const actualEmbedding = await import('../memory/embedding.js');
jest.unstable_mockModule('../memory/embedding.js', () => ({
  ...actualEmbedding,
  getCachedQueryEmbedding: async () => VECTOR,
}));

// Real scores stay far below the 0.9 from which `remember` updates a similar
// memory instead of adding one. The two tests of that branch set the score.
let bestScore: number | undefined;
const store = await import('../memory/store.js');
jest.unstable_mockModule('../memory/store.js', () => ({
  ...store,
  searchMemoriesReadOnly: async (...args: Parameters<typeof store.searchMemoriesReadOnly>) => {
    const [first, ...rest] = await store.searchMemoriesReadOnly(...args);
    if (!first || bestScore === undefined) return first ? [first, ...rest] : [];
    return [{ ...first, relevanceScore: bestScore }, ...rest];
  },
}));

const { closeDatabase, getDatabase, initDatabase } = await import('../database/init.js');
const { executeRemember } = await import('../tools/remember.js');
const { executeRecall } = await import('../tools/recall.js');
const { pause, resume } = await import('../api/control.js');

type Row = Record<string, unknown>;
const rows = (): Row[] => getDatabase().prepare('SELECT * FROM memories ORDER BY id').all() as Row[];

const NEXT = { title: 'Kettle shelf plan for the new kitchen beside the porch', content: 'The kettle shelf goes beside the porch door because the old wall is damp.' };
const search = { query: NEXT.title, project: 'openclaw', limit: 3 };

/** Store four similar memories, each with the vector of every query, and return their rows. */
async function storeFour(): Promise<Row[]> {
  for (const [place, project] of [['shelf', 'openclaw'], ['cellar', 'openclaw'], ['porch', 'garden'], ['attic', 'garden']]) {
    expect(await executeRemember({
      title: `Kettle ${place}`, content: `The purple kettle stands in the ${place} beside the marbles.`, project, scope: 'global',
    })).toMatchObject({ success: true });
  }
  getDatabase().prepare('UPDATE memories SET embedding = ?').run(Buffer.from(VECTOR.buffer));
  const stored = rows();
  expect(stored).toHaveLength(4);
  // Every test has a database of its own but the same ids, so the cooldown per
  // id of one test would reach into the next.
  for (const row of stored) store.clearEnrichmentCooldown(Number(row.id));
  return stored;
}

describe('the search before a save only reads', () => {
  beforeEach(() => {
    jest.spyOn(console, 'log').mockImplementation(() => {});
    initDatabase(':memory:');
    resume();
    bestScore = undefined;
  });
  afterEach(() => {
    resume();
    closeDatabase();
    jest.restoreAllMocks();
  });

  it('a save leaves every similar memory as it is, in all columns', async () => {
    const before = await storeFour();
    // The search does find them: they are not left alone for want of a hit.
    expect(await store.searchMemoriesExplained(search)).toHaveLength(3);
    expect(rows()).toEqual(before);

    expect(await executeRemember({ ...NEXT, project: 'openclaw' })).toMatchObject({ success: true });
    const after = rows();
    expect(after).toHaveLength(5);
    expect(after.slice(0, 4)).toEqual(before);
    expect(after[4]).toMatchObject(NEXT);
  });

  it('when Pause is set after the call has started, no stored memory is changed', async () => {
    const before = await storeFour();
    const answer = executeRemember({ ...NEXT, project: 'openclaw' });
    pause();
    expect(await answer).toMatchObject({ success: false, error: expect.stringContaining('Memory creation is currently paused.') });
    expect(rows()).toEqual(before);
  });

  it('a very similar memory is still updated, and only that one', async () => {
    const before = await storeFour();
    const [best] = await store.searchMemoriesExplained(search);
    bestScore = 0.95;
    expect(await executeRemember({ ...NEXT, project: 'openclaw' })).toMatchObject({
      success: true, memory: { id: best.memory.id, title: NEXT.title, reason: 'Updated existing similar memory with new content' },
    });
    const after = rows();
    expect(after).toHaveLength(4);
    expect(after.find((row) => row.id === best.memory.id)).toMatchObject(NEXT);
    const others = (all: Row[]): Row[] => all.filter((row) => row.id !== best.memory.id);
    expect(others(after)).toEqual(others(before));
  });

  it('a very similar memory with the same content is not written again', async () => {
    const before = await storeFour();
    const [best] = await store.searchMemoriesExplained(search);
    bestScore = 0.95;
    expect(await executeRemember({ title: NEXT.title, content: best.memory.content, project: 'openclaw' })).toMatchObject({
      success: true, memory: { id: best.memory.id, reason: 'Existing similar memory already up to date' },
    });
    expect(rows()).toEqual(before);
  });

  it('finds the same memories in the same order as the search of recall', async () => {
    await storeFour();
    const read = await store.searchMemoriesReadOnly(search);
    const recalled = await store.searchMemories(search);
    expect(read).toHaveLength(3);
    expect(read.map((r) => r.memory.id)).toEqual(recalled.map((r) => r.memory.id));
    expect(read.every((r) => r.explanation === undefined)).toBe(true);
  });

  it('recall still counts an access', async () => {
    await storeFour();
    const total = (): number => rows().reduce((sum, row) => sum + Number(row.access_count), 0);
    const before = total();
    const recalled = await executeRecall({
      query: 'purple kettle', project: 'openclaw', limit: 3, mode: 'search', includeDecayed: false, includeGlobal: true,
    });
    expect(recalled.count).toBe(3);
    expect(total()).toBeGreaterThan(before);
  });
});
