/**
 * Which memories are left when a pair of long-term memories is alike and the
 * tags of one, or of both, are damaged: after the `consolidate` command, after the
 * clean-up that runs by itself, and after two of these in a row.
 *
 * A pair is left alone when the tags of one are JSON but neither a list nor text.
 * Every other pair is merged. What is expected here is what 5.32.0 gives. All
 * data is made up.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { pinEnvironment } from './pinned-environment.js';
import { PAIR_SHAPES } from './stored-tag-shapes.js';

const restoreEnvironment = pinEnvironment();
const s = await import('./search-reads-harness.js');
const { consolidate, consolidateMemories, deduplicateMemories, fullCleanup } = await import('../memory/consolidate.js');

beforeEach(() => { s.open(); });
afterEach(() => { s.close(); });
afterAll(restoreEnvironment);

type Stored = string | Buffer | null;

// ── The memories ─────────────────────────────────────────────────────────

const TITLE = 'Lantern rota pier';
const ROTA = 'The lantern rota for the pier is kept in the blue folder beside the window';
type TextsName = 'nearly the same' | 'a little over half in common';
const TEXTS: Record<TextsName, [string, string]> = {
  'nearly the same': [`${ROTA} on Monday.`, `${ROTA} every Monday.`],
  'a little over half in common': [
    `${ROTA} and Anna checks it on Monday.`,
    `${ROTA} and the spare key hangs behind the harbour clock.`,
  ],
};
const EACH_TEXTS = Object.keys(TEXTS) as TextsName[];
const BREAD = 'Bread orders for the canteen go to the baker in Mill Lane before nine every morning.';
const GOOD_TAGS = '["pier"]';

/** Which memory of the pair has the damaged tags. */
type Side = 'the one with the higher salience' | 'the other one' | 'both';
const SIDES: Side[] = ['the one with the higher salience', 'the other one', 'both'];

/** The names of the memories in the open store, by id. */
let names: Map<number, string>;
beforeEach(() => { names = new Map(); });

/** Add a memory; `age` is in minutes. */
function add(name: string, text: { title: string; content: string }, tags: Stored, salience: number, age: number): void {
  const created = new Date(Date.now() - age * 60_000).toISOString().slice(0, 19).replace('T', ' ');
  const id = s.add(text, { type: 'long_term', tags, salience, created_at: created, sensitivity_level: 'INTERNAL' });
  names.set(id, name);
}
/** The pair: `high` has the higher salience and is the older one. */
function addPair(stored: Stored, side: Side, texts: TextsName): void {
  const [high, low] = TEXTS[texts];
  add('high', { title: TITLE, content: high }, side === 'the other one' ? GOOD_TAGS : stored, 0.9, 30);
  add('low', { title: TITLE, content: low }, side === 'the one with the higher salience' ? GOOD_TAGS : stored, 0.2, 20);
}
/** A pair with good tags about something else, older or newer than the pair above. */
function addGoodPair(age: number): void {
  add('good high', { title: 'Canteen bread orders', content: BREAD }, '["oats"]', 0.8, age + 1);
  add('good low', { title: 'Canteen bread orders', content: BREAD }, '["bread"]', 0.3, age);
}

interface State {
  name: string;
  title: unknown;
  content: unknown;
  /** The type and the bytes of the tag column. */
  tags: string;
  votes: unknown;
  lastVote: unknown;
  status: unknown;
  level: unknown;
  accesses: unknown;
}
/** Every memory in the store, in the order of the ids. */
function memories(): State[] {
  return s.getDatabase()
    .prepare("SELECT *, typeof(tags) || ' ' || hex(tags) AS tag_bytes FROM memories ORDER BY id")
    .all()
    .map((each) => {
      const row = each as Record<string, unknown>;
      return {
        name: names.get(Number(row.id)) ?? `unknown memory ${String(row.id)}`,
        title: row.title,
        content: row.content,
        tags: String(row.tag_bytes),
        votes: row.downvote_count,
        lastVote: row.last_downvoted_at,
        status: row.status,
        level: row.sensitivity_level,
        accesses: row.access_count,
      };
    });
}
const namesOf = (states: State[]): string[] => states.map(({ name }) => name);
const only = (states: State[], ...wanted: string[]): State[] => states.filter(({ name }) => wanted.includes(name));
const textsOf = (states: State[]): unknown[] => states.map(({ name, title, content }) => ({ name, title, content }));

// ── The runs ─────────────────────────────────────────────────────────────

/** What `shieldcortex consolidate` does with the memories. */
const command = (): void => {
  consolidate();
  consolidateMemories();
};
const cleanUp = (): void => { fullCleanup(); };

interface Run { name: string; steps: Array<() => void>; cleanUps: number; hasCommand: boolean }
const RUNS: Run[] = [
  { name: 'the command', steps: [command], cleanUps: 0, hasCommand: true },
  { name: 'the command twice', steps: [command, command], cleanUps: 0, hasCommand: true },
  { name: 'the clean-up', steps: [cleanUp], cleanUps: 1, hasCommand: false },
  { name: 'the clean-up twice', steps: [cleanUp, cleanUp], cleanUps: 2, hasCommand: false },
  { name: 'the clean-up and then the command', steps: [cleanUp, command], cleanUps: 1, hasCommand: true },
];
const EACH_RUN = RUNS.map((run) => [run.name, run] as const);

/**
 * The memories that 5.32.0 leaves of the pair, each with its votes against it.
 * The command deletes one memory of a pair that it merges. The clean-up deletes it
 * only when the texts are nearly the same, and otherwise votes it down each time.
 */
function leftBy5320(apart: boolean, texts: TextsName, { cleanUps, hasCommand }: Run): Array<[string, number]> {
  if (apart) return [['high', 0], ['low', 0]];
  if (hasCommand || texts === 'nearly the same') return [['high', 0]];
  return [['high', 0], ['low', cleanUps]];
}

describe.each(EACH_RUN)('%s', (_run, run) => {
  describe.each(EACH_TEXTS)('texts: %s', (texts) => {
    it.each(PAIR_SHAPES.map(({ name, stored, apart = false }) => [name, apart ? 'left apart' : 'merged', stored, apart] as const))(
      '%s: %s', (_name, _outcome, stored, apart) => {
        for (const side of SIDES) {
          s.close();
          s.open();
          names = new Map();
          addPair(stored, side, texts);
          const before = memories();
          for (const step of run.steps) step();
          const after = memories();
          expect({ side, left: after.map(({ name, votes }) => [name, votes]) })
            .toEqual({ side, left: leftBy5320(apart, texts, run) });
          expect(textsOf(after)).toEqual(textsOf(only(before, ...namesOf(after))));
          if (apart) expect({ side, after }).toEqual({ side, after: before });
        }
      });
  });
});

// ── Other memories in the same store ─────────────────────────────────────

const OBJECT = '{"a":"harbour"}';
const PLAIN_TEXT = 'harbour, boats';
const TWO_FORMS: Array<[string, string, boolean]> = [['an object', OBJECT, true], ['plain text', PLAIN_TEXT, false]];

describe.each(TWO_FORMS)('beside a pair with %s as tags', (_form, stored, apart) => {
  describe.each([['an older', 60], ['a newer', 5]])('%s pair with good tags', (_age, age) => {
    it.each(EACH_RUN)('is merged as in a store of its own: %s', (_run, run) => {
      const goodPairAfter = (addOthers: () => void): State[] => {
        s.close();
        s.open();
        names = new Map();
        addOthers();
        addGoodPair(age);
        for (const step of run.steps) step();
        return memories();
      };
      const alone = goodPairAfter(() => {});
      expect(namesOf(alone)).toEqual(['good high']);
      expect(alone[0].tags).toBe(`text ${Buffer.from('["oats","bread"]').toString('hex').toUpperCase()}`);
      for (const side of SIDES) {
        const beside = goodPairAfter(() => addPair(stored, side, 'a little over half in common'));
        expect({ side, good: only(beside, 'good high', 'good low') }).toEqual({ side, good: alone });
        expect(only(beside, 'high', 'low').map(({ name, votes }) => [name, votes]))
          .toEqual(leftBy5320(apart, 'a little over half in common', run));
      }
    });
  });
});

/**
 * A third memory with good tags that is like both, with a salience between the
 * two. It is merged with a memory of the pair that has good tags too.
 */
const LEFT_OF_THREE: Record<Side, string[]> = {
  'the one with the higher salience': ['high', 'third'],
  'the other one': ['high', 'low'],
  both: ['high', 'low', 'third'],
};

describe.each(TWO_FORMS)('a third memory like both, beside a pair with %s as tags', (_form, stored, apart) => {
  describe.each(EACH_TEXTS)('texts: %s', (texts) => {
    it.each(SIDES)('damaged tags on: %s', (side) => {
      addPair(stored, side, texts);
      add('third', { title: TITLE, content: `${ROTA} and Omar has the list.` }, GOOD_TAGS, 0.5, 10);
      const before = memories();
      command();
      const after = memories();
      expect(namesOf(after)).toEqual(apart ? LEFT_OF_THREE[side] : ['high']);
      expect(textsOf(after)).toEqual(textsOf(only(before, ...namesOf(after))));
      if (apart) {
        const damaged = side === 'both' ? ['high', 'low'] : side === 'the other one' ? ['low'] : ['high'];
        expect(only(after, ...damaged)).toEqual(only(before, ...damaged));
      }
    });
  });
});

// ── The preview ──────────────────────────────────────────────────────────

describe('a dry run of deduplicateMemories', () => {
  it.each(SIDES)('has a good pair in it, and not the one that is left alone; damaged tags on: %s', (side) => {
    addPair(OBJECT, side, 'nearly the same');
    addGoodPair(5);
    const before = memories();
    const preview = deduplicateMemories({ dryRun: true });
    expect(preview.merged).toBe(1);
    expect(preview.pairs.map(({ kept, removed }) => [names.get(kept), names.get(removed)])).toEqual([['good high', 'good low']]);
    expect(memories()).toEqual(before);
    expect(deduplicateMemories()).toEqual(preview);
    expect(namesOf(memories())).toEqual(['high', 'low', 'good high']);
  });
});
