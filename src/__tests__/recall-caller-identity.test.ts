/**
 * The vector step of recall uses the caller's identity, and recall changes
 * access counts, and an access changes links, only on memories the caller may
 * read. Every "unchanged" compares the whole row.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import type { DefenceSource } from '../defence/types.js';

const s = await import('./search-reads-harness.js');
const { executeGetMemory, formatRecallResult } = await import('../tools/recall.js');
const { DEFAULT_CONFIG } = await import('../memory/types.js');
const { executeStartSession } = await import('../tools/context.js');
type Row = Record<string, unknown>;

const AGENT: DefenceSource = { type: 'agent', identifier: 'agent-spawned' };
const WEB: DefenceSource = { type: 'web', identifier: 'page' };
const PEER: DefenceSource = { type: 'cli', identifier: 'peer' };
const MODES = ['search', 'recent', 'important'] as const;
const QUERY = 'Kettle schema model with purple marbles moved to zanzibar7731 cellar by hand';
/** The words of the query are in `STORED`, and none of them is in `OTHER_WORDS`. */
const STORED = { title: 'Kettle schema model with purple marbles near green window', content: 'Kettle schema model with purple marbles' };
const OTHER_WORDS = { title: 'Lantern on the porch', content: 'A lantern stands on the porch' };
/** High enough for every mode of recall. */
const HIGH = { salience: 0.9, decayed_score: 0.9 };
const QUARANTINED = { trust_score: 0 };

const db = () => s.getDatabase();
const ownedBy = (source: DefenceSource): Row => ({ source: `${source.type}:${source.identifier}` });
const count = (id: number): number => Number(s.rowOf(id).access_count);
const links = (): Array<[unknown, unknown, unknown]> => s.rowsOf('memory_links').map((row) => [row.source_id, row.target_id, row.strength]);
const denials = (): number =>
  (db().prepare("SELECT COUNT(*) AS n FROM defence_audit WHERE firewall_result = 'BLOCK' AND operation = 'read'").get() as { n: number }).n;

/** Copies of a memory, all columns, with their own ids. */
function copies(id: number, times: number): number[] {
  const columns = (db().prepare('PRAGMA table_info(memories)').all() as Array<{ name: string }>)
    .map(({ name }) => name).filter((name) => name !== 'id' && name !== 'uuid').join(', ');
  const copy = db().prepare(
    `INSERT INTO memories (uuid, ${columns}) SELECT lower(hex(randomblob(16))), ${columns} FROM memories WHERE id = ?`,
  );
  return Array.from({ length: times }, () => Number(copy.run(id).lastInsertRowid));
}

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });

describe('a memory the caller may not read stays as it is, in every column', () => {
  const unchanged = async (source: DefenceSource | undefined, mode: (typeof MODES)[number]): Promise<void> => {
    const before = s.rowsOf('memories');
    expect(before.length).toBeGreaterThan(0);
    expect(await s.recall({ query: QUERY, mode, source })).toMatchObject({ success: true, count: 0, memories: [] });
    expect(s.rowsOf('memories')).toEqual(before);
    expect(links()).toEqual([]);
  };

  describe.each([['agent', AGENT], ['web', WEB]])('recall by a caller of type %s, memories of another owner', (_type, source) => {
    it.each(MODES)('mode %s', async (mode) => {
      s.add(STORED, HIGH);
      s.add(STORED, HIGH);
      await unchanged(source, mode);
    });
  });

  describe.each([['the owner', PEER], ['no named caller', undefined]])('recall by %s of a quarantined memory', (_label, source) => {
    it.each(MODES)('mode %s', async (mode) => {
      s.add(STORED, { ...HIGH, ...ownedBy(PEER), ...QUARANTINED });
      await unchanged(source, mode);
    });
  });

  it.each([
    ['recallWithEmbeddings', undefined],
    ['its vector step alone', []],
  ])('%s', async (_label, existingResults) => {
    s.add(STORED, HIGH);
    s.add(STORED, { ...HIGH, ...ownedBy(AGENT), ...QUARANTINED });
    const before = s.rowsOf('memories');
    expect(await s.store.recallWithEmbeddings(QUERY, { project: s.PROJECT, source: AGENT, existingResults })).toEqual([]);
    expect(s.rowsOf('memories')).toEqual(before);
  });
});

describe('the vector step of recall uses the caller\'s identity', () => {
  it('200 memories the caller may not read do not take the place of one it may read', async () => {
    const first = s.add(OTHER_WORDS, HIGH);
    copies(first, 204);
    const own = s.add(OTHER_WORDS, { ...ownedBy(AGENT), salience: 0.4, decayed_score: 0.4 });
    const before = s.rowsOf('memories').filter((row) => row.id !== own);

    expect(s.ids((await s.recall({ query: QUERY, source: AGENT })).memories)).toEqual([own]);
    expect(count(own)).toBeGreaterThan(0);
    expect(s.rowsOf('memories').filter((row) => row.id !== own)).toEqual(before);
    expect(s.ids(await s.store.recallWithEmbeddings(QUERY, { project: s.PROJECT, source: AGENT }))).toEqual([own]);
  });

  it('it writes no denial of its own', async () => {
    const first = s.add(STORED, HIGH);
    copies(first, 30);
    let before = denials();
    await s.store.searchMemories({ query: QUERY, project: s.PROJECT, limit: 10, includeGlobal: true }, undefined, AGENT);
    const ofTextSearch = denials() - before;
    expect(ofTextSearch).toBeGreaterThan(0);
    before = denials();
    await s.recall({ query: QUERY, source: AGENT });
    expect(denials() - before).toBe(ofTextSearch);
    before = denials();
    await s.store.recallWithEmbeddings(QUERY, { project: s.PROJECT, source: AGENT, existingResults: [] });
    expect(denials()).toBe(before);
  });

  it('results that are given are used as they are, also when there are none', async () => {
    // Without a vector only a text search finds it.
    const id = s.add(STORED, { embedding: null });
    const query = 'purple marbles';
    const before = s.rowOf(id);
    expect(await s.store.recallWithEmbeddings(query, { project: s.PROJECT, existingResults: [] })).toEqual([]);
    expect(s.rowOf(id)).toEqual(before);
    expect(s.ids(await s.store.recallWithEmbeddings(query, { project: s.PROJECT }))).toEqual([id]);
    expect(count(id)).toBe(1);
  });

  it('recall finds a readable memory that the text search leaves out', async () => {
    // Two archived ones are more similar and take its places in the text search.
    for (let i = 0; i < 2; i++) s.add(OTHER_WORDS, { status: 'archived' });
    const id = s.add(OTHER_WORDS, {
      embedding: Buffer.from(new Float32Array(384).map((_value, at) => (at < 300 ? 0.05 : 0)).buffer),
    });
    expect(await s.store.searchMemories({ query: QUERY, project: s.PROJECT, limit: 1 }, undefined, PEER)).toEqual([]);
    expect(count(id)).toBe(0);
    expect(s.ids((await s.recall({ query: QUERY, source: PEER, limit: 1 })).memories)).toEqual([id]);
    expect(count(id)).toBe(1);
  });

  it('without a caller, the order is: text search first, then by similarity', async () => {
    const leaning = (share: number): Row =>
      ({ embedding: Buffer.from(new Float32Array(384).map((_value, at) => (at < 384 * share ? 0.05 : 0)).buffer) });
    const low = { salience: 0.05, decayed_score: 0.05 };
    const half = s.add(OTHER_WORDS, { ...low, ...leaning(0.5) });
    const whole = s.add(OTHER_WORDS, { ...low, ...leaning(1) });
    s.add(OTHER_WORDS, { ...low, ...leaning(0.05) });
    const most = s.add(OTHER_WORDS, { ...low, ...leaning(0.8) });
    const text = s.add(STORED, { embedding: null });
    const found = await s.store.recallWithEmbeddings('purple marbles', { project: s.PROJECT });
    expect(s.ids(found)).toEqual([text, whole, most, half]);
  });
});

describe('the vector step checks the rows it returns', () => {
  /** The vector step alone; `change` runs after it picked its candidates and before it loads the rows. */
  async function recallWhile(change: () => void, source?: DefenceSource): Promise<number[]> {
    let runs = 0;
    s.whenQueryVectorIsRead(() => { runs += 1; change(); });
    const found = await s.store.recallWithEmbeddings(QUERY, { project: s.PROJECT, source, existingResults: [] });
    // The vector is only asked for when there is a candidate.
    expect(runs).toBe(1);
    return s.ids(found);
  }
  const giveAway = (id: number) => (): void => {
    db().prepare("UPDATE memories SET source = 'user:other' WHERE id = ?").run(id);
  };

  it('a memory that changes owner in between is left out for a caller', async () => {
    const id = s.add(OTHER_WORDS, ownedBy(AGENT));
    expect(await recallWhile(giveAway(id), AGENT)).toEqual([]);
  });

  it('without a caller it is returned', async () => {
    const id = s.add(OTHER_WORDS, ownedBy(AGENT));
    expect(await recallWhile(giveAway(id))).toEqual([id]);
    expect(s.rowOf(id).source).toBe('user:other');
  });

  it('the other memories are still returned', async () => {
    const changed = s.add(OTHER_WORDS, ownedBy(AGENT));
    const kept = s.add(OTHER_WORDS, ownedBy(AGENT));
    expect(await recallWhile(giveAway(changed), AGENT)).toEqual([kept]);
  });
});

describe('shared context counts only the memories it may show', () => {
  /** A category of the summary each, and the same words for the query. */
  const CATEGORIES = ['architecture', 'pattern', 'todo'] as const;
  const addAll = (columns: Row): number[] => CATEGORIES.map((category) => s.add({ ...STORED, category }, { ...HIGH, ...columns }));

  it.each<[string, () => Promise<{ success: boolean; context?: string }>]>([
    ['get_context without a query', () => s.getContext()],
    ['get_context with a query', () => s.getContext(QUERY)],
    ['start_session', () => executeStartSession({ project: s.PROJECT })],
  ])('%s', async (_label, openContext) => {
    const kept = [...addAll(QUARANTINED), ...addAll(ownedBy(WEB))];
    const before = kept.map(s.rowOf);
    expect((await openContext()).context).not.toContain('Kettle');
    expect(kept.map(s.rowOf)).toEqual(before);

    const shown = addAll({});
    expect((await openContext()).context).toContain('Kettle');
    expect(shown.map(count).every((n) => n > 0)).toBe(true);
    expect(kept.map(s.rowOf)).toEqual(before);
  });
});

describe('an access links a memory only with memories the caller may read', () => {
  it('those it may not read get no link, and do not take the place of one it may read', async () => {
    const opened = s.add(STORED, ownedBy(AGENT));
    for (let i = 0; i < 12; i++) s.add(OTHER_WORDS);
    const own = s.add(OTHER_WORDS, ownedBy(AGENT));
    const before = denials();
    expect(executeGetMemory({ id: opened, source: AGENT })).toMatchObject({ success: true });
    expect(links()).toEqual([[opened, own, 0.2]]);
    expect(denials()).toBe(before);
  });

  it('a link with a memory the caller may not read keeps its strength', async () => {
    const opened = s.add(STORED, ownedBy(AGENT));
    const other = s.add(OTHER_WORDS);
    const own = s.add(OTHER_WORDS, ownedBy(AGENT));
    s.store.createMemoryLink(other, opened, 'related', 0.4);
    s.store.createMemoryLink(opened, own, 'related', 0.4);
    expect((await s.recall({ query: QUERY, source: AGENT, limit: 1 })).success).toBe(true);
    expect(executeGetMemory({ id: opened, source: AGENT })).toMatchObject({ success: true });
    const strength = new Map(links().map(([from, to, value]) => [from === opened ? to : from, Number(value)]));
    expect(strength.get(other)).toBe(0.4);
    expect(strength.get(own)).toBeGreaterThan(0.4);
  });

  it('a quarantined memory gets no link', () => {
    const opened = s.add(STORED, { ...ownedBy(AGENT), ...QUARANTINED });
    s.add(OTHER_WORDS, ownedBy(AGENT));
    expect(executeGetMemory({ id: opened, source: AGENT })).toEqual({ success: false, error: expect.stringContaining('not found') });
    expect(links()).toEqual([]);
  });

  it('a link of a quarantined memory keeps its strength', () => {
    const opened = s.add(STORED, { ...ownedBy(AGENT), ...QUARANTINED });
    const own = s.add(OTHER_WORDS, ownedBy(AGENT));
    s.store.createMemoryLink(opened, own, 'related', 0.4);
    const before = s.rowsOf('memory_links');
    expect(executeGetMemory({ id: opened, source: AGENT })).toEqual({ success: false, error: expect.stringContaining('not found') });
    expect(s.rowsOf('memory_links')).toEqual(before);
  });

  it('a readable memory is linked with a readable one', () => {
    const opened = s.add(STORED, ownedBy(AGENT));
    const own = s.add(OTHER_WORDS, ownedBy(AGENT));
    expect(executeGetMemory({ id: opened, source: AGENT })).toMatchObject({ success: true });
    expect(links()).toEqual([[opened, own, 0.2]]);
  });

  it('without a caller, up to 10 recently opened memories are linked', () => {
    const opened = s.add(STORED);
    for (let i = 0; i < 12; i++) s.add(OTHER_WORDS);
    expect(executeGetMemory({ id: opened })).toMatchObject({ success: true });
    expect(links()).toHaveLength(10);
  });
});

describe('recall can list fewer contradictions', () => {
  const RESTRICTED = { sensitivity_level: 'RESTRICTED' };
  const ENGINES = ['legacy', 'rrf'] as const;
  const LINE = /contradiction link/;
  /** All its words are in `STORED`. */
  const WORDS = 'Kettle schema model';
  let found: number;
  /** Let exactly these memories contradict the one the query finds. */
  function link(...others: number[]): void {
    db().prepare('DELETE FROM memory_links').run();
    for (const id of others) s.store.createMemoryLink(id, found, 'contradicts', 0.9);
  }
  function contradicting(title: string, columns: Row = {}): number {
    const id = s.add({ ...OTHER_WORDS, title }, columns);
    link(id);
    return id;
  }
  const named = (id: number, title: string) => ({ memoryId: id, title, score: 0.9 });
  const recalled = async (source?: DefenceSource) => {
    const result = await s.recall({ query: WORDS, source });
    expect(s.ids(result.memories)).toContain(found);
    return { contradictions: result.contradictions?.get(found), text: formatRecallResult(result) };
  };
  /** What a direct caller of the search gets for the memory, with its explanation. */
  const explained = async (engine: (typeof ENGINES)[number], source?: DefenceSource) => {
    const ranker = { engine, weights: { fts: 0.4, vector: 0.6, graph: 0.3 }, rrfK: 60 };
    const results = await s.store.searchMemoriesExplained({ query: WORDS, project: s.PROJECT }, { ...DEFAULT_CONFIG, ranker }, source);
    const result = results.find(({ memory }) => memory.id === found)!;
    expect(result.explanation!.eligibility).toBe(result.recallEligibility);
    return {
      contradictions: result.contradictions,
      eligibility: result.recallEligibility,
      lines: result.explanation!.reasons.filter((reason) => LINE.test(reason)),
    };
  };

  beforeEach(() => { found = s.add(STORED, HIGH); });

  describe.each<[string, Row]>([
    ['case 1', RESTRICTED],
    ['case 2', { ...ownedBy(PEER), ...QUARANTINED }],
  ])('a shorter list, %s', (_label, columns) => {
    it('recall lists none', async () => {
      contradicting('Violet anchor', columns);
      const { contradictions, text } = await recalled(PEER);
      expect(contradictions).toBeUndefined();
      expect(text).not.toMatch(/CONTRADICTS|Violet|Unknown/);
    });

    it.each(ENGINES)('the search counts none (%s)', async (engine) => {
      contradicting('Violet anchor', columns);
      expect(await explained(engine, PEER)).toMatchObject({
        contradictions: undefined, eligibility: { eligible: true, reasons: [] }, lines: [],
      });
    });

    it('recall lists one of two', async () => {
      const hidden = contradicting('Violet anchor', columns);
      const readable = contradicting('Amber anchor');
      link(hidden, readable);
      const { contradictions, text } = await recalled(PEER);
      expect(contradictions).toEqual([named(readable, 'Amber anchor')]);
      expect(text).toContain(`CONTRADICTS: "Amber anchor" (ID ${readable})`);
      expect(text).not.toMatch(/Violet|Unknown/);
    });
  });

  it('a contradiction is listed with its id, title and score', async () => {
    const readable = contradicting('Amber anchor');
    expect((await recalled(PEER)).contradictions).toEqual([named(readable, 'Amber anchor')]);
  });

  it.each(ENGINES)('the count is that of the listed ones (%s)', async (engine) => {
    const hidden = copies(contradicting('Violet anchor', RESTRICTED), 14);
    const readable = contradicting('Amber anchor');
    link(...hidden, readable);
    expect(await explained(engine, PEER)).toMatchObject({
      contradictions: [named(readable, 'Amber anchor')],
      eligibility: { eligible: false, reasons: ['1 contradiction link attached'] },
      lines: ['1 contradiction link attached'],
    });
  });

  it.each(ENGINES)('without a source the list and the count are the same as before (%s)', async (engine) => {
    const hidden = contradicting('Violet anchor', RESTRICTED);
    const readable = contradicting('Amber anchor');
    link(hidden, readable);
    const both = [named(hidden, 'Violet anchor'), named(readable, 'Amber anchor')];
    expect(await explained(engine)).toMatchObject({
      contradictions: both,
      eligibility: { eligible: false, reasons: ['2 contradiction links attached'] },
      lines: ['2 contradiction links attached'],
    });
    expect((await recalled()).contradictions).toEqual(both);
  });

  it('a memory that is not in the answer has no entry of its own', async () => {
    const readable = contradicting('Amber anchor');
    db().prepare('UPDATE memories SET trust_score = 0 WHERE id = ?').run(found);
    const withCaller = await s.recall({ query: WORDS, source: PEER });
    expect(s.ids(withCaller.memories)).toEqual([readable]);
    expect(withCaller.contradictions).toBeUndefined();
  });

  it('without a source its entry stays', async () => {
    const readable = contradicting('Amber anchor');
    db().prepare('UPDATE memories SET trust_score = 0 WHERE id = ?').run(found);
    const { memories, contradictions } = await s.recall({ query: WORDS });
    expect(s.ids(memories)).toEqual([readable]);
    expect(contradictions?.get(found)).toEqual([named(readable, 'Amber anchor')]);
  });

  it('a shorter list writes no more denials', async () => {
    const hidden = contradicting('Violet anchor', RESTRICTED);
    const denialsOfARecall = async (): Promise<number> => {
      const before = denials();
      await recalled(PEER);
      return denials() - before;
    };
    link();
    const unlinked = await denialsOfARecall();
    link(hidden);
    expect(await denialsOfARecall()).toBe(unlinked);
  });
});

it('recall raises the access count of a memory the caller may read', async () => {
  const id = s.add(STORED);
  for (const mode of MODES) {
    const before = count(id);
    db().prepare('UPDATE memories SET salience = 0.9, decayed_score = 0.9').run();
    expect(s.ids((await s.recall({ query: QUERY, mode, source: PEER })).memories)).toEqual([id]);
    expect(count(id)).toBeGreaterThan(before);
  }
});
