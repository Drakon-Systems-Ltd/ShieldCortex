/** The rule for stored tags, and the SQL that must always give the same answer. */
import { afterAll, beforeAll, describe, expect, it, jest } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import Database from 'better-sqlite3';
import { isJsonButNoListOrText, parseStoredTags, readStoredTags, storedTagsSql } from '../memory/stored-tags.js';
import { PAIR_SHAPES, TAG_SHAPES, type TagShape } from './stored-tag-shapes.js';

/** More values, for this suite only. */
const MORE: TagShape[] = [
  { name: 'empty list', stored: '[]', kept: [], damaged: false },
  { name: 'list with an empty text', stored: '[""]', kept: [''], damaged: false },
  { name: 'good list with spaces, an escape and a repeated tag', stored: ' [ "b\\u006fats" ,"harbour","harbour" ]\n', kept: ['boats', 'harbour', 'harbour'], damaged: false },
  { name: 'good list whose text looks like JSON', stored: '["[1]","null","5","{}"]', kept: ['[1]', 'null', '5', '{}'], damaged: false },
  { name: 'mixed list whose text looks like JSON', stored: '[1,"[1]","null","5","{}"]', kept: ['[1]', 'null', '5', '{}'], damaged: true },
  { name: 'mixed list with quotes and other scripts', stored: '["a \\"b\\" \\\\ c",true,"höfen","港",false]', kept: ['a "b" \\ c', 'höfen', '港'], damaged: true },
  { name: 'mixed list out of alphabetical order', stored: '["z",1,"a","m",2,"b"]', kept: ['z', 'a', 'm', 'b'], damaged: true },
  { name: 'spaces and line breaks', stored: ' \t\r\n ', kept: [], damaged: false },
  { name: 'JSON null with spaces', stored: ' null ', kept: [], damaged: false },
  { name: 'JSON true', stored: 'true', kept: [], damaged: true },
  { name: 'list in single quotes', stored: "['harbour']", kept: [], damaged: true },
  { name: 'list that is cut off', stored: '["harbour","bo', kept: [], damaged: true },
  { name: 'list with text after it', stored: '["harbour"] boats', kept: [], damaged: true },
  { name: 'list with a NUL at its end', stored: '["harbour"]\0', kept: [], damaged: true },
  { name: 'good list with an escaped NUL', stored: '["a\\u0000b"]', kept: ['a\0b'], damaged: false },
  { name: 'good list with an unpaired surrogate', stored: '["\\udc00"]', kept: ['\udc00'], damaged: false },
  { name: 'a good list as bytes', stored: Buffer.from('["harbour"]'), kept: [], damaged: true },
];
const ALL = [...TAG_SHAPES, ...MORE];
const EACH = ALL.map((shape) => [shape.name, shape] as const);
const isGoodList = ({ stored, damaged }: TagShape): boolean =>
  !damaged && typeof stored === 'string' && stored.trim().startsWith('[');

let db: Database.Database;
beforeAll(() => {
  db = new Database(':memory:');
  // As in `memories`: there is a column `type`, and tags is a text column.
  db.exec('CREATE TABLE memories (id INTEGER PRIMARY KEY, type TEXT, tags TEXT)');
});
afterAll(() => { db.close(); });

/** The SQL on a column with an alias, a column without one, and a named parameter. */
function reader(on: Database.Database): (value: unknown) => unknown[] {
  const clear = on.prepare('DELETE FROM memories');
  const add = on.prepare("INSERT INTO memories (type, tags) VALUES ('text', ?)");
  const withAlias = on.prepare(`SELECT ${storedTagsSql(on, 'm.tags')} FROM memories m`).pluck();
  const withoutAlias = on.prepare(`SELECT ${storedTagsSql(on, 'tags')} FROM memories`).pluck();
  const parameter = on.prepare(`SELECT ${storedTagsSql(on, '@tags')}`).pluck();
  return (value) => {
    clear.run();
    add.run(value);
    return [withAlias.get(), withoutAlias.get(), parameter.get({ tags: value })];
  };
}

describe('one rule for stored tags', () => {
  it.each(EACH)('%s', (_name, shape) => {
    const { stored, kept, damaged } = shape;
    const text = isGoodList(shape) ? stored : JSON.stringify(kept);
    expect(readStoredTags(stored)).toEqual({ tags: kept, stored: text, damaged });
    expect(parseStoredTags(stored)).toEqual(kept);
    expect(reader(db)(stored)).toEqual([text, text, text]);
  });

  it('what the rule gives is good: a second time changes nothing', () => {
    for (const { stored, kept } of ALL) {
      const once = readStoredTags(stored).stored;
      expect(readStoredTags(once)).toEqual({ tags: kept, stored: once, damaged: false });
      expect(reader(db)(once)).toEqual([once, once, once]);
    }
  });

  it('a value that is missing is no tags', () => {
    expect(readStoredTags(undefined)).toEqual({ tags: [], stored: '[]', damaged: false });
  });

  it('gives valid UTF-8, also for a tag that is an unpaired surrogate', () => {
    for (const { stored } of ALL) {
      const bytes = db.prepare(`SELECT CAST(${storedTagsSql(db, '@tags')} AS BLOB)`).pluck().get({ tags: stored }) as Buffer;
      expect(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes)).toBe(readStoredTags(stored).stored);
    }
  });
});

describe('JSON that is neither a list nor text', () => {
  it.each(PAIR_SHAPES.map(({ name, stored, apart = false }) => [name, apart, stored] as const))('%s: %s', (_name, apart, stored) => {
    expect(isJsonButNoListOrText(stored)).toBe(apart);
  });

  it('a value that is missing is not', () => {
    expect(isJsonButNoListOrText(undefined)).toBe(false);
  });
});

describe('the SQL', () => {
  /** Numbers from 0 up to 1, the same ones in every run. */
  function numbers(seed: number): () => number {
    let state = seed;
    return () => {
      state = (state + 0x6d2b79f5) | 0;
      let t = Math.imul(state ^ (state >>> 15), 1 | state);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  it('agrees with the rule for thousands of made-up values', () => {
    const next = numbers(20261226);
    const pick = <T>(from: readonly T[]): T => from[Math.floor(next() * from.length)];
    const several = (most: number, make: () => string): string[] => Array.from({ length: Math.floor(next() * (most + 1)) }, make);
    const space = (): string => (next() < 0.8 ? '' : pick([' ', '\n', '\t', '\r', '  ']));
    const text = (): string => `"${several(4, () => pick(
      ['harbour', 'boats', 'é', '港', '⚓️', ' ', ',', '[', ']', '\\"', '\\\\', '\\n', '\\/', '\\u006f', '\\u0000', '\\ud800', '\\udc00', '\\ud83d\\ude00'])).join('')}"`;
    const other = (): string => pick(['5', '-0.5e3', '1e999', 'true', 'false', 'null', '{}', '[]', '{"harbour":"boats"}', '["harbour"]', '[["a",1],{"b":[2]}]']);
    /** Not JSON, although some readers let it pass. */
    const wrong = (): string => pick(
      ["'harbour'", '+5', '.5', '05', '0x1F', 'NaN', 'Infinity', '"a\tb"', '"a\nb"', '"\\x41"', '"\\v"', '"\\u12"', '"\\\'"', '{a:1}', '', '/* harbour */ 5', 'harbour', '"open']);
    const list = (entry: () => string): string => `${space()}[${several(5, () => `${space()}${entry()}${space()}`).join(',')}]${space()}`;
    const make: Array<() => string> = [
      () => list(text),
      () => list(() => (next() < 0.6 ? text() : other())),
      () => list(() => (next() < 0.8 ? text() : wrong())),
      () => pick([other, wrong, text, space])(),
      () => { const good = list(text); return good.slice(0, Math.floor(next() * good.length)); },
      () => {
        const good = list(text);
        const at = Math.floor(next() * (good.length + 1));
        return good.slice(0, at) + pick(['\0', '\0junk', ',', ']', '[', '"', '\\', '\ufeff', '\u00a0', '\v', '//', '\u2028']) + good.slice(at);
      },
    ];

    const read = reader(db);
    const seen = { good: 0, mixed: 0, damaged: 0, empty: 0 };
    for (let at = 0; at < 3000; at++) {
      const value = make[at % make.length]();
      const rule = readStoredTags(value);
      const kind = rule.stored === value ? 'good' : !rule.damaged ? 'empty' : rule.tags.length > 0 ? 'mixed' : 'damaged';
      seen[kind]++;
      const answers = read(value);
      if (answers.some((answer) => answer !== rule.stored)) {
        // Only on a difference, and with the value that shows it.
        expect({ value, answers }).toEqual({ value, answers: [rule.stored, rule.stored, rule.stored] });
      }
    }
    for (const count of Object.values(seen)) expect(count).toBeGreaterThan(50);
  });

  it('passes a good list on by itself and hands every other value to the rule', () => {
    const own = new Database(':memory:');
    const handed: unknown[] = [];
    try {
      const register = own.function.bind(own) as (name: string, options: object, rule: (value: unknown) => unknown) => Database.Database;
      jest.spyOn(own, 'function').mockImplementation(((name: string, options: object, rule: (value: unknown) => unknown) =>
        register(name, options, (value) => { handed.push(value); return rule(value); })) as never);
      const read = own.prepare(`SELECT ${storedTagsSql(own, '@tags')}`).pluck();
      for (const shape of ALL) {
        handed.length = 0;
        read.get({ tags: shape.stored });
        expect(handed).toEqual(isGoodList(shape) ? [] : [shape.stored]);
      }
    } finally {
      own.close();
    }
  });
});

describe('the connection', () => {
  const DAMAGED = '["harbour",5]';
  const readOn = (on: Database.Database): unknown => on.prepare(`SELECT ${storedTagsSql(on, '@tags')}`).pluck().get({ tags: DAMAGED });

  it('gets the rule once, however often the SQL is built', () => {
    const own = new Database(':memory:');
    try {
      const register = jest.spyOn(own, 'function');
      for (let at = 0; at < 3; at++) expect(readOn(own)).toBe('["harbour"]');
      expect(register).toHaveBeenCalledTimes(1);
    } finally {
      own.close();
    }
  });

  it('two connections in one process each get it, and a third that did not ask does not have it', () => {
    const [first, second, third] = [new Database(':memory:'), new Database(':memory:'), new Database(':memory:')];
    try {
      const sql = `SELECT ${storedTagsSql(first, '@tags')}`;
      expect(readOn(first)).toBe('["harbour"]');
      expect(() => third.prepare(sql)).toThrow(/no such function: shieldcortex_/);
      expect(readOn(second)).toBe('["harbour"]');
      expect(readOn(first)).toBe('["harbour"]');
    } finally {
      for (const each of [first, second, third]) each.close();
    }
  });

  it('can be read-only', () => {
    const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-stored-tags-'));
    const file = path.join(folder, 'memories.db');
    const writer = new Database(file);
    writer.exec('CREATE TABLE memories (id INTEGER PRIMARY KEY, type TEXT, tags TEXT)');
    const insert = writer.prepare('INSERT INTO memories (tags) VALUES (?)');
    for (const { stored } of ALL) insert.run(stored);
    writer.close();
    const own = new Database(file, { readonly: true });
    try {
      expect(own.prepare(`SELECT ${storedTagsSql(own, 'tags')} FROM memories ORDER BY id`).pluck().all())
        .toEqual(ALL.map(({ stored }) => readStoredTags(stored).stored));
    } finally {
      own.close();
      fs.rmSync(folder, { recursive: true, force: true });
    }
  });
});
