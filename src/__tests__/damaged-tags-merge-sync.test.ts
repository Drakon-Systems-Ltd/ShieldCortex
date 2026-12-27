/**
 * Stored tags of every shape in the merge of similar memories and in the synced
 * record. Damaged tags do not decide what is sent, and they take no good tag with
 * them. They do not decide what is merged either, with one exception: a pair of
 * long-term memories is left alone when the tags of one are JSON but neither a
 * list nor text. A merge keeps the damaged part of a list in the column, but
 * only text is read or sent as a tag.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { pinEnvironment } from './pinned-environment.js';
import { SHARED_TAG, TAG_SHAPES, type TagShape } from './stored-tag-shapes.js';

const restoreEnvironment = pinEnvironment();
const s = await import('./search-reads-harness.js');
const { clearCloudConfigCache, setCloudConfig } = await import('../cloud/config.js');
const { buildMemoryUpsertOutboxRecord, syncAllMemoriesToCloud } = await import('../cloud/memory-sync.js');
const { deduplicateMemories, mergeSimilarMemories } = await import('../memory/consolidate.js');

const EACH_SHAPE = TAG_SHAPES.map((shape) => [shape.name, shape] as const);
const GOOD_LISTS: Array<[string, string]> = [
  ['one tag', '["harbour"]'],
  ['several tags, not in alphabetical order', '["winter","harbour","boats"]'],
  ['a repeated tag', '["boats","harbour","boats"]'],
  ['an empty text', '["","harbour"]'],
  ['accents and an emoji', '["café","höfen","⚓️"]'],
  ['spaces inside the JSON', ' [ "blue folder" ,  "harbour" ]\n'],
  ['a tag that the other memory has too', '["harbour","pier"]'],
];
const parsed = (stored: string): string[] => JSON.parse(stored) as string[];

/** A list that is nested too deep to be looked at, as a merge stores it. */
const TOO_DEEP: unknown = JSON.parse(`${'['.repeat(7)}"[REDACTED:unscanned]"${']'.repeat(7)}`);
/** What a merge stores of the tags: every entry when they are a list, and nothing of another value. */
function entriesOf({ name, stored }: TagShape): unknown[] {
  if (name === 'list nested deeper than SQLite reads') return [SHARED_TAG, TOO_DEEP];
  try {
    const value: unknown = JSON.parse(String(stored));
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });
afterAll(restoreEnvironment);

const TEXT = { title: 'Lantern rota', content: 'The lantern rota for the pier is kept in the blue folder.' };
const NEARLY_THE_SAME = { title: 'Lantern rota pier', content: TEXT.content };
const SIMILAR = { title: 'Lantern rota pier', content: 'The lantern rota for the pier is kept in the office by the window.' };
const UNRELATED = { title: 'Bakery hours', content: 'The bakery opens at seven on market days.' };
const OTHER_TAGS = ['quay', 'pier'];
const UNRELATED_TAGS = '[ "oats","bread" ]';

const MERGES: Array<[string, 'short_term' | 'long_term', () => unknown]> = [
  ['similar short-term memories', 'short_term', () => mergeSimilarMemories(s.PROJECT)],
  ['a pair of long-term memories', 'long_term', () => deduplicateMemories()],
];

describe.each(MERGES)('merge of %s', (_label, type, merge) => {
  const isApart = ({ apart }: TagShape): boolean => type === 'long_term' && apart === true;
  const merged = EACH_SHAPE.filter(([, shape]) => !isApart(shape));
  const leftApart = EACH_SHAPE.filter(([, shape]) => isApart(shape));

  /** Merge a memory with the given tags, one that is like it, and an unrelated one, in a new database. */
  function mergeWith(stored: TagShape['stored'], isKept: boolean, other = NEARLY_THE_SAME) {
    s.close();
    s.open();
    const first = s.add(TEXT, { type, tags: stored, salience: isKept ? 0.9 : 0.2 });
    const second = s.add(other, { type, tags: JSON.stringify(OTHER_TAGS), salience: isKept ? 0.2 : 0.9 });
    const unrelated = s.add(UNRELATED, { type, tags: UNRELATED_TAGS, salience: 0.5 });
    const before = s.rowsOf('memories');
    const result = merge();
    const rows = s.rowsOf('memories');
    return {
      kept: isKept ? first : second,
      merged: isKept ? second : first,
      unrelated,
      before,
      rows,
      /** Everything that the merge decided, without the tags. */
      decided: { result, rows: rows.map((row) => [row.id, row.type, row.status, row.downvote_count, row.access_count, row.content]) },
      ids: rows.map((row) => row.id),
      tagsOf: (id: number) => s.rowOf(id).tags,
    };
  }

  describe.each([['on the memory that is kept', true], ['on the other memory', false]])('%s', (_where, isKept) => {
    it.each(merged)('%s', (_name, shape) => {
      const { stored, kept } = shape;
      const after = mergeWith(stored, isKept);
      expect(after.ids).toEqual([after.kept, after.unrelated]);
      const union = (own: unknown[]): unknown[] => (isKept ? [...own, ...OTHER_TAGS] : [...OTHER_TAGS, ...own]);
      expect(after.tagsOf(after.kept)).toBe(JSON.stringify(union(entriesOf(shape))));
      expect(s.store.getMemoryById(after.kept)?.tags).toEqual(union(kept));
      expect(after.tagsOf(after.unrelated)).toBe(UNRELATED_TAGS);
      expect(after.decided).toEqual(mergeWith('[]', isKept).decided);
    });

    it.each(GOOD_LISTS)('good tags, the ones of the kept memory first and each once: %s', (_name, stored) => {
      const after = mergeWith(stored, isKept);
      const union = isKept ? [...parsed(stored), ...OTHER_TAGS] : [...OTHER_TAGS, ...parsed(stored)];
      expect(after.tagsOf(after.kept)).toBe(JSON.stringify([...new Set(union)]));
    });
  });

  if (leftApart.length > 0) {
    describe.each([['nearly the same', NEARLY_THE_SAME], ['similar', SIMILAR]])('a pair that is left alone, with texts that are %s', (_texts, other) => {
      it.each(leftApart.flatMap(([name, { stored }]) => [true, false].map((isKept) => [
        name, isKept ? 'the memory that would be kept' : 'the other memory', stored, isKept,
      ] as const)))('%s on %s', (_name, _where, stored, isKept) => {
        const after = mergeWith(stored, isKept, other);
        expect(after.decided.result).toEqual({ merged: 0, pairs: [] });
        expect(after.rows).toHaveLength(3);
        expect(after.rows).toEqual(after.before);
      });
    });
  }

  it.each(merged)('a memory that is only voted down keeps its own stored tags: %s', (_name, shape) => {
    const { stored, kept } = shape;
    const after = mergeWith(stored, false, SIMILAR);
    expect(after.ids).toEqual([after.merged, after.kept, after.unrelated]);
    expect(s.rowOf(after.merged)).toMatchObject({ type, downvote_count: 1, tags: stored });
    expect(after.tagsOf(after.kept)).toBe(JSON.stringify([...OTHER_TAGS, ...entriesOf(shape)]));
    expect(s.store.getMemoryById(after.kept)?.tags).toEqual([...OTHER_TAGS, ...kept]);
    expect(after.decided).toEqual(mergeWith('[]', false, SIMILAR).decided);
  });
});

describe('good tags are loaded as they are stored', () => {
  it.each(GOOD_LISTS)('%s', (_name, stored) => {
    expect(s.store.getMemoryById(s.add(TEXT, { tags: stored }))?.tags).toEqual(parsed(stored));
  });
});

describe('the synced record', () => {
  const ADDRESS = 'https://example.invalid';
  const PUBLIC = { sensitivity_level: 'PUBLIC' };
  const previousDir = process.env.SHIELDCORTEX_CONFIG_DIR;
  const realFetch = globalThis.fetch;
  let configDir: string;
  let received: Array<{ local_id: number; tags: unknown }>;
  let otherAddresses: string[];

  /** Accepts a request only when the tags of every record in it are a list of text. */
  const receive = async (url: unknown, init?: { body?: unknown }): Promise<Response> => {
    if (!String(url).startsWith(`${ADDRESS}/`)) {
      otherAddresses.push(String(url));
      throw new Error('unexpected address');
    }
    const { memories } = JSON.parse(String(init?.body)) as { memories: typeof received };
    const good = memories.every(({ tags }) => Array.isArray(tags) && tags.every((tag) => typeof tag === 'string'));
    if (good) received.push(...memories);
    return new Response(null, { status: good ? 200 : 400 });
  };
  /** Only once the memories are there, so that saving them sends nothing. */
  const turnSyncOn = (): void => setCloudConfig({ cloudEnabled: true, cloudApiKey: 'sc_test_key_not_real', cloudBaseUrl: ADDRESS });

  beforeEach(() => {
    configDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-synced-tags-'));
    process.env.SHIELDCORTEX_CONFIG_DIR = configDir;
    clearCloudConfigCache();
    received = [];
    otherAddresses = [];
    globalThis.fetch = receive as typeof fetch;
  });
  afterEach(() => {
    globalThis.fetch = realFetch;
    if (previousDir === undefined) delete process.env.SHIELDCORTEX_CONFIG_DIR;
    else process.env.SHIELDCORTEX_CONFIG_DIR = previousDir;
    clearCloudConfigCache();
    fs.rmSync(configDir, { recursive: true, force: true });
  });

  it.each([
    ...EACH_SHAPE.map(([name, { stored, kept }]) => [name, stored, kept] as const),
    ...GOOD_LISTS.map(([name, stored]) => [name, stored, parsed(stored)] as const),
  ])('has a list of text as its tags: %s', (_name, stored, tags) => {
    const id = s.add(TEXT, { ...PUBLIC, tags: stored });
    turnSyncOn();
    expect(buildMemoryUpsertOutboxRecord(id)?.tags).toEqual(tags);
  });

  it.each(EACH_SHAPE)('a full sync sends every memory, with this one among four good ones: %s', async (_name, { stored, kept }) => {
    const add = (tags: TagShape['stored'], at: number): number =>
      s.add({ title: `${UNRELATED.title} ${at}`, content: `${UNRELATED.content} Note ${at}.` }, { ...PUBLIC, tags });
    const good = GOOD_LISTS.slice(0, 4).map(([, tags], at) => ({ local_id: add(tags, at), tags: parsed(tags) }));
    const damaged = { local_id: add(stored, 4), tags: kept };
    turnSyncOn();
    expect(await syncAllMemoriesToCloud()).toMatchObject({ total: 5, synced: 5, failed: 0 });
    expect(received.map(({ local_id, tags }) => ({ local_id, tags }))).toEqual([...good, damaged]);
    expect(s.rowsOf('sync_queue')).toEqual([]);
    expect(otherAddresses).toEqual([]);
  });
});
