/**
 * A search only reads the text of memories, whoever asks for it: `recall`,
 * `get_context`, `forget`, the dashboard, LangChain and the library functions.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';

const s = await import('./search-reads-harness.js');
type Row = Record<string, unknown>;

const STORED = {
  title: 'Kettle schema model with purple marbles near green window',
  content: 'Kettle schema model with purple marbles windowsill',
};
/** Long, and with words that are not in the stored text. */
const QUERY = 'Kettle schema model with purple marbles moved to zanzibar7731 cellar by hand';
const text = ({ title, content, content_hash }: Row): Row => ({ title, content, content_hash });

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });

describe.each(s.SEARCHES)('a search only reads the text of memories: %s', (_caller, search) => {
  it.each([['as usual', false], ['while saving is paused', true]])('%s', async (_label, paused) => {
    const id = s.add(STORED);
    const before = s.rowOf(id);
    expect(before.content_hash).toEqual(expect.any(String));
    if (paused) s.pause();
    expect(await search(QUERY)).toEqual([id]);
    expect(text(s.rowOf(id))).toEqual(text(before));
  });
});

describe('forget with a query', () => {
  /** Every table of the database, all rows and columns. */
  function everything(): Record<string, Row[]> {
    const db = s.getDatabase();
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").all() as Array<{ name: string }>;
    return Object.fromEntries(tables.map(({ name }) => [name, db.prepare(`SELECT * FROM "${name}"`).all() as Row[]]));
  }

  function addThree(): { found: number[]; other: number } {
    const found = [
      s.add(STORED),
      s.add({ title: 'Purple marbles beside the kettle', content: 'Purple marbles and a kettle on the windowsill' }),
    ];
    const other = s.add({ title: 'Purple marbles for the kettle shelf', content: 'Purple marbles and a kettle to sort', category: 'todo' });
    s.store.createMemoryLink(found[0], other, 'related', 0.4);
    return { found, other };
  }

  it.each([
    ['a dry run', { dryRun: true }, { success: true, wouldDelete: 2 }],
    ['a dry run with confirm', { dryRun: true, confirm: true }, { success: true, wouldDelete: 2 }],
    ['a call without confirm', {}, { success: false, wouldDelete: 2 }],
  ])('%s changes nothing', async (_label, input, answer) => {
    const { found } = addThree();
    const before = everything();
    expect(Object.keys(before)).toEqual(expect.arrayContaining(['memories', 'memory_links', 'events']));
    expect(before.memory_links).toHaveLength(1);

    const result = await s.forget({ query: QUERY, category: 'note', ...input });
    expect(result).toMatchObject(answer);
    expect(s.ids(result.memories).sort()).toEqual(found);
    expect(everything()).toEqual(before);
  });

  it('a dry run for a project without a match changes nothing in the others', async () => {
    s.add({ ...STORED, scope: 'global' });
    const before = everything();
    expect(await s.forget({ query: QUERY, project: 'elsewhere', dryRun: true })).toEqual({ success: true, deleted: 0, memories: [] });
    expect(everything()).toEqual(before);
  });

  it('belowSalience is compared with the stored salience, in every run', async () => {
    const below = Array.from({ length: 7 }, () => s.add(STORED, { salience: 0.49 }));
    const above = s.add(STORED, { salience: 0.51 });
    const before = s.rowOf(above);
    const run = async (input: Row): Promise<number[]> =>
      s.ids((await s.forget({ query: QUERY, belowSalience: 0.5, ...input })).memories).sort((a, b) => a - b);

    expect(await run({ dryRun: true })).toEqual(below);
    expect(await run({ dryRun: true })).toEqual(below);
    expect(await run({ confirm: true })).toEqual(below);
    expect(s.rowsOf('memories')).toEqual([before]);
  });

  it('belowSalience keeps a memory exactly at the limit', async () => {
    const below = [s.add(STORED, { salience: 0.49 }), s.add(STORED, { salience: 0.49 })];
    const at = s.add(STORED, { salience: 0.5 });
    const before = s.rowOf(at);
    const result = await s.forget({ query: QUERY, belowSalience: 0.5, confirm: true });
    expect(s.ids(result.memories).sort((a, b) => a - b)).toEqual(below);
    expect(s.rowsOf('memories')).toEqual([before]);
  });

  it('a single match below the limit is deleted without confirm', async () => {
    const below = s.add(STORED, { salience: 0.49 });
    const above = s.add(STORED, { salience: 0.51 });
    const before = s.rowOf(above);
    const result = await s.forget({ query: QUERY, belowSalience: 0.5 });
    expect(result).toMatchObject({ success: true, deleted: 1 });
    expect(s.ids(result.memories)).toEqual([below]);
    expect(s.rowsOf('memories')).toEqual([before]);
  });

  it('a confirmed run deletes what it found, and leaves the rest as it is', async () => {
    const { found, other } = addThree();
    const before = s.rowOf(other);
    const result = await s.forget({ query: QUERY, category: 'note', confirm: true });
    expect(result).toMatchObject({ success: true, deleted: 2 });
    expect(s.ids(result.memories).sort()).toEqual(found);
    expect(s.rowsOf('memories')).toEqual([before]);
  });
});

it('the enrich route of the dashboard adds the text it is given', async () => {
  const id = s.add(STORED);
  const answer = await s.invokeRoute('POST /api/memories/:id/enrich', {
    params: { id: String(id) }, body: { context: QUERY, contextType: 'search' },
  });
  expect(answer).toMatchObject({ enriched: true });
  expect(s.rowOf(id).content).toContain('zanzibar7731');
});
