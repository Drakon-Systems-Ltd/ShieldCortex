/**
 * The writes that keep the stored tags of a memory, for `damaged-tags-writes.test.ts`:
 * the shapes of the tags, the routes, and what is in the row after each of two
 * steps. The first step is the write itself. The second one is an edit that puts
 * an address into the text. All data is made up.
 */
import { isDeepStrictEqual } from 'util';

const s = await import('./search-reads-harness.js');
const { consolidateMemories, deduplicateMemories, mergeSimilarMemories } = await import('../memory/consolidate.js');

const NI_NUMBER = 'QQ123456C';
const SSN = 123456789;
/** Neither may be left anywhere in a row, unless a case says so. */
export const IDENTIFIERS = [NI_NUMBER, String(SSN)];

const twice = (value: unknown): string => JSON.stringify(JSON.stringify(value));
export const WRITE_SHAPES: Record<string, string> = {
  'an object in a list': JSON.stringify(['hr', { ni_number: NI_NUMBER }]),
  'a number named by its key, in a list': JSON.stringify(['hr', { ssn: SSN }]),
  'an object without a list': JSON.stringify({ ssn: SSN }),
  'a list encoded twice': twice(['hr', { ni_number: NI_NUMBER }]),
  'an object encoded twice': twice({ ssn: SSN }),
  'a text encoded twice': twice(`NINO ${NI_NUMBER}`),
  'a JSON text': JSON.stringify(`NINO ${NI_NUMBER}`),
  'plain text': `hr, NINO ${NI_NUMBER}`,
  'a good list with an identifier': JSON.stringify(['hr', `NINO ${NI_NUMBER}`]),
  'a damaged list with nothing to redact': '["hr", 5, {"x": 1}]',
};

const ADDRESS = 'anna@example.org';
const SECOND_ADDRESS = 'ben@example.org';
const hidden = (text: string): string => text.replace(/[a-z]+@example\.org/g, '[REDACTED:email]');

interface Texts { title: string; content: string; metadata?: Record<string, unknown> }
const LETTER: Texts = { title: 'Starter list', content: `Write to ${ADDRESS} about the start.` };
const FOLDER: Texts = { title: 'Second starter list', content: 'Bring the blue folder on Monday.' };
const ROTA: Texts = { title: 'Lantern rota', content: 'The lantern rota for the pier is kept in the blue folder.' };
const ROTA_AGAIN: Texts = { title: 'Lantern rota pier', content: ROTA.content };
const OTHER_TAGS = '["pier"]';

type Add = typeof s.add;
/** The outcome of a merge that leaves both memories as they were, in every column. */
export const LEFT_APART = 'left apart';
export interface Route {
  name: string;
  kind: 'edit' | 'byHand' | 'automatic';
  /** The memory with the tags is the one that is left, and not the one that is merged into it. */
  kept: boolean;
  /** A merge of long-term memories. */
  longTerm?: boolean;
  /** Do the write on a memory with these tags. Gives the memory that is left and the text it should have, or that both were left apart. */
  run: (tags: string, add: Add) => { id: number; text: Texts; returned?: string[] } | typeof LEFT_APART;
}

const edit = (name: string, changes: Partial<Texts>): Route => ({
  name,
  kind: 'edit',
  kept: true,
  run: (tags, add) => {
    const id = add(LETTER, { tags, sensitivity_level: 'INTERNAL' });
    const returned = s.store.updateMemory(id, changes)?.tags;
    return { id, text: { ...LETTER, ...changes }, returned };
  },
});
const WHERE = (kept: boolean): string => (kept ? 'on the memory that is kept' : 'on the other memory');
const byHand = (kept: boolean): Route => ({
  name: `merge by hand, ${WHERE(kept)}`,
  kind: 'byHand',
  kept,
  run: (tags, add) => {
    const keptId = add(LETTER, { tags: kept ? tags : OTHER_TAGS, sensitivity_level: 'INTERNAL' });
    const removedId = add(FOLDER, { tags: kept ? OTHER_TAGS : tags, sensitivity_level: 'INTERNAL' });
    const returned = s.store.mergeMemories(keptId, removedId)?.tags;
    const content = `${LETTER.content}\n\nMerged from duplicate (${FOLDER.title}):\n${FOLDER.content}`;
    return { id: keptId, text: { title: LETTER.title, content }, returned };
  },
});
const automatic = (name: string, type: 'short_term' | 'long_term', merge: () => unknown, kept: boolean): Route => ({
  name: `${name}, ${WHERE(kept)}`,
  kind: 'automatic',
  kept,
  longTerm: type === 'long_term',
  run: (tags, add) => {
    const own = add(ROTA, { type, tags, salience: kept ? 0.9 : 0.2, sensitivity_level: 'INTERNAL' });
    const other = add(ROTA_AGAIN, { type, tags: OTHER_TAGS, salience: kept ? 0.2 : 0.9, sensitivity_level: 'INTERNAL' });
    const before = s.rowsOf('memories');
    merge();
    const after = s.rowsOf('memories');
    if (isDeepStrictEqual(after, before)) return LEFT_APART;
    if (after.length !== 1) throw new Error('both memories are left, but not as they were');
    return kept ? { id: own, text: ROTA } : { id: other, text: ROTA_AGAIN };
  },
});

export const ROUTES: Route[] = [
  edit('edit of the content', { content: `Ask ${ADDRESS} for the list.` }),
  edit('edit of the title', { title: `Starter list of ${ADDRESS}` }),
  edit('edit of the metadata', { metadata: { contact: ADDRESS } }),
  byHand(true),
  byHand(false),
  ...[true, false].flatMap((kept) => [
    automatic('deduplicateMemories', 'long_term', () => deduplicateMemories(), kept),
    automatic('mergeSimilarMemories', 'short_term', () => mergeSimilarMemories(s.PROJECT), kept),
    automatic('consolidateMemories', 'long_term', () => consolidateMemories(), kept),
  ]),
];

/** The level, whether the address in the row can be read, and the tag column as it is stored. */
function stateOf(id: number, text: Texts): string {
  const row = s.rowOf(id);
  const { title, content } = row;
  const is = (change: (part: string) => string): boolean =>
    title === change(text.title) && content === change(text.content)
    && (text.metadata === undefined || row.metadata === change(JSON.stringify(text.metadata)));
  const readable = is((part) => part);
  const redacted = is(hidden);
  if (!readable && !redacted) throw new Error(`unexpected text: ${JSON.stringify([title, content, row.metadata])}`);
  const address = readable && redacted ? 'no address' : redacted ? 'redacted' : 'readable';
  return `${String(row.sensitivity_level)} | ${address} | ${String(row.tags)}`;
}

export interface Written { id: number; states: string[]; returned?: string[]; failure?: string }

/** Both steps in the open database. `check` looks at the memory after each. */
export function writeTwice(route: Route, tags: string, check: (id: number) => void = () => {}, add: Add = s.add): Written {
  let first: ReturnType<Route['run']>;
  try {
    first = route.run(tags, add);
  } catch (error) {
    return { id: 0, states: [], failure: String((error as Error).message) };
  }
  if (first === LEFT_APART) return { id: 0, states: [LEFT_APART] };
  const { id } = first;
  const states = [stateOf(id, first.text)];
  check(id);
  // What the first step left, with an address in a new text.
  const { title, metadata } = s.rowOf(id);
  const content = `Ask ${SECOND_ADDRESS} at the desk.`;
  s.store.updateMemory(id, { content });
  states.push(stateOf(id, { title: String(title), content, metadata: JSON.parse(String(metadata)) as Record<string, unknown> }));
  check(id);
  return { id, states, returned: first.returned };
}

// ── What each case gives ─────────────────────────────────────────────────

export interface Expected {
  /** The state after each step, or only that both memories were left apart. */
  now: string[];
  /** What 5.32.0 gives, where that is something else: the states, or a write that fails. */
  was?: string[] | 'fails';
  /** The routes that `was` is about, when it is not all of them. */
  wasOn?: string[];
}

const both = (state: string, tags: string): string[] => [`${state} | ${tags}`, `${state} | ${tags}`];
/** Redacted in both steps. */
const redacts = (tags: string): string[] => both('CONFIDENTIAL | redacted', tags);
/** An automatic merge does not look at the text. The edit after it redacts, because of what is left in the tags. */
const redactsNext = (tags: string): string[] => [`INTERNAL | no address | ${tags}`, `CONFIDENTIAL | redacted | ${tags}`];
/** Redacted in the first step. No part of the value is stored, so the edit after it only keeps the level. */
const redactsOnce = (tags: string): string[] => [`CONFIDENTIAL | redacted | ${tags}`, `CONFIDENTIAL | readable | ${tags}`];
/** Nothing is redacted. */
const leaves = (tags: string): string[] => both('INTERNAL | readable', tags);
const leavesNext = (tags: string): string[] => [`INTERNAL | no address | ${tags}`, `INTERNAL | readable | ${tags}`];

interface ShapeCases { edit: Expected; byHand: (kept: boolean) => Expected; automatic: (kept: boolean) => Expected; longTerm?: Expected }
const PIER = OTHER_TAGS;
/** The entries of a stored list with the tag of the other memory, in the order of the merge. */
const withPier = (entries: string, kept: boolean): string => (kept ? `[${entries},"pier"]` : `["pier",${entries}]`);
/** A list: what is left in it is stored with the tags of the other memory. All as in 5.32.0. */
const list = (entries: string): ShapeCases => ({
  edit: { now: redacts(`[${entries}]`) },
  byHand: (kept) => ({ now: redacts(withPier(entries, kept)) }),
  automatic: (kept) => ({ now: redactsNext(withPier(entries, kept)) }),
});
/** 5.32.0 merges a text as if each of its characters was a tag. */
const characters = (text: string, kept: boolean): string =>
  JSON.stringify([...new Set(kept ? [...text, 'pier'] : ['pier', ...text])]);
const text = (shape: string, edited: string, byHand: string[]): ShapeCases => {
  const value = JSON.parse(WRITE_SHAPES[shape]) as string;
  return {
    edit: { now: redacts(edited) },
    byHand: (kept) => ({ now: byHand, was: leaves(characters(value, kept)) }),
    automatic: (kept) => ({ now: leavesNext(PIER), was: leavesNext(characters(value, kept)) }),
  };
};

export const EXPECTED: Record<string, ShapeCases> = {
  'an object in a list': list('"hr",{"ni_number":"[REDACTED:ni-number]"}'),
  'a number named by its key, in a list': list('"hr",{"ssn":"[REDACTED:ssn]"}'),
  'a good list with an identifier': list('"hr","NINO [REDACTED:ni-number]"'),
  'an object without a list': {
    edit: { now: redacts('{"ssn":"[REDACTED:ssn]"}') },
    byHand: () => ({ now: redactsOnce(PIER), was: 'fails' }),
    automatic: () => ({ now: leavesNext(PIER) }),
    // 5.32.0 did not merge these either: the first merge ended with an error, the second one skipped the pair.
    longTerm: { now: [LEFT_APART], was: 'fails', wasOn: ['deduplicateMemories'] },
  },
  'a list encoded twice': text('a list encoded twice',
    String.raw`"[\"hr\",{\"ni_number\":\"[REDACTED:ni-number]\"}]"`, leaves(PIER)),
  'an object encoded twice': text('an object encoded twice',
    String.raw`"{\"ssn\":\"[REDACTED:ssn]\"}"`, leaves(PIER)),
  'a text encoded twice': text('a text encoded twice', String.raw`"\"NINO [REDACTED:ni-number]\""`, redactsOnce(PIER)),
  'a JSON text': text('a JSON text', '"NINO [REDACTED:ni-number]"', redactsOnce(PIER)),
  'plain text': {
    edit: { now: redactsOnce('[]'), was: leaves(WRITE_SHAPES['plain text']) },
    byHand: () => ({ now: redactsOnce(PIER), was: leaves(PIER) }),
    automatic: () => ({ now: leavesNext(PIER) }),
  },
  'a damaged list with nothing to redact': {
    edit: { now: leaves(WRITE_SHAPES['a damaged list with nothing to redact']) },
    byHand: (kept) => ({ now: leaves(withPier('"hr",5,{"x":1}', kept)) }),
    automatic: (kept) => ({ now: leavesNext(withPier('"hr",5,{"x":1}', kept)) }),
  },
};

/** The case of a shape on a route; `was` only when it is about this route. */
export function expectedOf(shape: string, { name, kind, kept, longTerm }: Route): Expected {
  const cases = EXPECTED[shape];
  const { now, was, wasOn } = kind === 'edit' ? cases.edit : (longTerm && cases.longTerm) || cases[kind](kept);
  return was === undefined || (wasOn && !wasOn.some((each) => name.startsWith(each))) ? { now } : { now, was };
}

// ── Good lists ───────────────────────────────────────────────────────────

/** Lists with only text, always the same ones: tags, identifiers, addresses, markers, repeats and other spacing. */
export function goodLists(count: number): string[] {
  let seed = 5321;
  const below = (limit: number): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return Math.floor((seed / 2 ** 32) * limit);
  };
  const words = ['hr', 'pier', 'harbour', 'blue folder', '', 'café', '⚓️', 'a"b', 'line\nbreak', '5', 'null', '{"x":1}', '[1]', '\ud800'];
  const special = [`NINO ${NI_NUMBER}`, `ssn ${SSN}`, 'salary 55000', ADDRESS, `${NI_NUMBER} ${ADDRESS}`, '[REDACTED:ssn]', '[REDACTED:email]'];
  return Array.from({ length: count }, () => {
    const tags = Array.from({ length: below(7) }, () => (below(4) === 0 ? special[below(special.length)] : words[below(words.length)]));
    return below(3) === 0 ? ` ${JSON.stringify(tags, null, 1)}` : JSON.stringify(tags);
  });
}

/** A copy of a saved memory under another title and text. Much faster than saving each one. */
export function quickAdd(): Add {
  const template = s.rowOf(s.add(LETTER));
  return ({ title, content }, columns = {}) => {
    const row: Record<string, unknown> = { ...template, embedding: null, uuid: `copy-${++copies}`, title, content, ...columns };
    delete row.id;
    const names = Object.keys(row);
    return Number(s.getDatabase()
      .prepare(`INSERT INTO memories (${names.join(', ')}) VALUES (${names.map(() => '?').join(', ')})`)
      .run(...Object.values(row)).lastInsertRowid);
  };
}
let copies = 0;
