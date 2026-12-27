/** Importing an old database whose stored tags are damaged, with `memories migrate-legacy`. */
import { afterAll, afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import Database from 'better-sqlite3';
import { TAG_SHAPES, type TagShape } from '../../__tests__/stored-tag-shapes.js';
import { handleMemoriesCommand, migrateLegacy } from '../migrate-legacy.js';

type Row = { id: number; uuid: string; title: string; content: string; tags: string | null; bytes: Buffer | null; sensitivity_level: string };
type Seed = { uuid: string; title: string; content?: string; tags: TagShape['stored'] };

const schema = fs.readFileSync(
  path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'database', 'schema.sql'), 'utf-8');
// Both files are named in every call, so the ones in the home folder are not used.
const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-import-'));
const oldPath = path.join(folder, 'old', 'memories.db');
const targetPath = path.join(folder, 'new', 'memories.db');
const EACH_SHAPE = TAG_SHAPES.map((shape) => [shape.name, shape] as const);
const DAMAGED = TAG_SHAPES.filter(({ damaged }) => damaged).length;
const GOOD: Seed = { uuid: 'old-good', title: 'Lantern rota', tags: '["harbour"]' };
const seedOf = ({ name, stored }: TagShape): Seed => ({ uuid: `old-${name}`, title: `Winter list ${name}`, tags: stored });

const printed: string[] = [];

/** These files are thrown away, so a write does not wait for the disk. */
function open(file: string): Database.Database {
  const db = new Database(file);
  db.pragma('synchronous = OFF');
  return db;
}

/** An empty database with the current schema. It is made once and copied for each test. */
const emptyTarget = path.join(folder, 'empty.db');
const empty = open(emptyTarget);
empty.exec(schema);
empty.close();

function createOld(rows: Seed[]): void {
  const db = open(oldPath);
  db.exec(`
    CREATE TABLE memories (
      id INTEGER PRIMARY KEY, uuid TEXT, type TEXT, category TEXT, title TEXT, content TEXT, project TEXT,
      tags TEXT, salience REAL, decayed_score REAL, access_count INTEGER, last_accessed TEXT,
      created_at TEXT, metadata TEXT, embedding BLOB, scope TEXT, transferable INTEGER
    );
    CREATE TABLE memory_links (source_id INTEGER, target_id INTEGER, relationship TEXT, strength REAL, created_at TEXT);
  `);
  for (const row of rows) {
    db.prepare(`
      INSERT INTO memories (uuid, type, category, title, content, tags, salience, created_at, last_accessed, metadata, scope, transferable)
      VALUES (?, 'long_term', 'note', ?, ?, ?, 0.5, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z', '{}', 'project', 0)
    `).run(row.uuid, row.title, row.content ?? 'Kept in the blue folder.', row.tags);
  }
  db.close();
}

function rowsIn(file: string): Row[] {
  const db = new Database(file, { readonly: true });
  try {
    return db.prepare('SELECT *, CAST(tags AS BLOB) AS bytes FROM memories ORDER BY id').all() as Row[];
  } finally {
    db.close();
  }
}

/** The stored tags, which must be text, and valid UTF-8 also for a tag that is an unpaired surrogate. */
function tagsIn(file: string): string[] {
  return rowsIn(file).map(({ tags, bytes }) => {
    expect(typeof tags).toBe('string');
    expect(new TextDecoder('utf-8', { fatal: true }).decode(bytes!)).toBe(tags);
    return tags!;
  });
}
/** The lines about tags, by how they start: a path on another line can hold the word too. */
const tagLines = (): string[] => printed.filter((line) => line.startsWith('    tags:'));

beforeEach(() => {
  for (const file of [oldPath, targetPath]) {
    fs.rmSync(path.dirname(file), { recursive: true, force: true });
    fs.mkdirSync(path.dirname(file), { recursive: true });
  }
  fs.copyFileSync(emptyTarget, targetPath);
  printed.length = 0;
  for (const method of ['log', 'error', 'warn'] as const) {
    jest.spyOn(console, method).mockImplementation((...args: unknown[]) => { printed.push(args.map(String).join(' ')); });
  }
});
afterEach(() => {
  for (const method of ['log', 'error', 'warn'] as const) (console[method] as unknown as { mockRestore(): void }).mockRestore();
});
afterAll(() => {
  fs.rmSync(folder, { recursive: true, force: true });
});

describe('memories migrate-legacy', () => {
  let report: ReturnType<typeof migrateLegacy>;
  const run = async (...flags: string[]): Promise<void> => {
    await handleMemoriesCommand(['migrate-legacy', '--source', oldPath, ...flags], {
      migrateLegacy: (options) => (report = migrateLegacy({ ...options, target: targetPath })),
    });
    expect(report.sources[0].error).toBeUndefined();
  };

  it.each(EACH_SHAPE)('%s', async (_name, shape) => {
    createOld([GOOD, seedOf(shape)]);
    const before = rowsIn(oldPath);
    await run();
    expect(tagsIn(targetPath)).toEqual([GOOD.tags, JSON.stringify(shape.kept)]);
    expect(report.sources[0].tagsDropped).toBe(shape.damaged ? 1 : 0);
    expect(tagLines()).toEqual(shape.damaged
      ? ['    tags:     1 memory had damaged tags; readable tags kept, the rest left out'] : []);
    expect(rowsIn(oldPath)).toEqual(before);
  });

  it.each(EACH_SHAPE)('a dry run counts the same and writes nothing: %s', async (_name, shape) => {
    createOld([GOOD, seedOf(shape)]);
    await run('--dry-run');
    expect(report.sources[0].tagsDropped).toBe(shape.damaged ? 1 : 0);
    expect(tagLines()).toEqual(shape.damaged
      ? ['    tags:     1 memory had damaged tags; readable tags would be kept, the rest left out'] : []);
    expect(rowsIn(targetPath)).toEqual([]);
  });

  it('keeps what can be read of each and counts every damaged memory, on a line after the one on memories', async () => {
    createOld([GOOD, ...TAG_SHAPES.map(seedOf)]);
    await run();
    expect(tagsIn(targetPath)).toEqual([GOOD.tags, ...TAG_SHAPES.map(({ kept }) => JSON.stringify(kept))]);
    expect(report.sources[0].tagsDropped).toBe(DAMAGED);
    const line = `    tags:     ${DAMAGED} memories had damaged tags; readable tags kept, the rest left out`;
    expect(tagLines()).toEqual([line]);
    expect(printed[printed.indexOf(line) - 1]).toMatch(/^ {4}memories: /);
    expect(printed[printed.indexOf(line) + 1]).toMatch(/^ {4}links: /);
  });

  it('a dry run of all of them counts the same and writes nothing', async () => {
    createOld([GOOD, ...TAG_SHAPES.map(seedOf)]);
    const before = rowsIn(oldPath);
    await run('--dry-run');
    expect(report.sources[0].tagsDropped).toBe(DAMAGED);
    expect(tagLines()).toEqual(
      [`    tags:     ${DAMAGED} memories had damaged tags; readable tags would be kept, the rest left out`]);
    expect(rowsIn(targetPath)).toEqual([]);
    expect(rowsIn(oldPath)).toEqual(before);
  });

});

describe('memories migrate-legacy, with redaction on', () => {
  const previous = process.env.SHIELDCORTEX_PII_REDACTION;
  beforeEach(() => { process.env.SHIELDCORTEX_PII_REDACTION = 'on'; });
  afterEach(() => {
    if (previous === undefined) delete process.env.SHIELDCORTEX_PII_REDACTION;
    else process.env.SHIELDCORTEX_PII_REDACTION = previous;
  });
  const run = (): void => {
    const [source] = migrateLegacy({ sources: [oldPath], target: targetPath }).sources;
    expect(source.error).toBeUndefined();
    dropped = source.tagsDropped;
  };
  let dropped: number;

  /** Made-up identifier. The damaged tags are what makes the first memory confidential. */
  const IDENTIFIED: Seed[] = [
    { uuid: 'a', title: 'Payroll contact', content: 'Ask the payroll team about the starter.', tags: 'hr, NINO QQ123456C' },
    { uuid: 'b', title: 'National Insurance QQ123456C', content: 'National Insurance QQ123456C.', tags: 'hr, NINO QQ123456C' },
    { uuid: 'c', title: 'Payroll contact', content: 'Ask the payroll team about the starter.', tags: 'hr, payroll' },
  ];

  it('an identifier in damaged tags still counts for the sensitivity level and for the redaction of the text', () => {
    createOld(IDENTIFIED);
    run();
    expect(rowsIn(targetPath).map((row) => [row.title, row.content, row.sensitivity_level])).toEqual([
      ['Payroll contact', 'Ask the payroll team about the starter.', 'CONFIDENTIAL'],
      ['National Insurance [REDACTED:ni-number]', 'National Insurance [REDACTED:ni-number].', 'CONFIDENTIAL'],
      ['Payroll contact', 'Ask the payroll team about the starter.', 'INTERNAL'],
    ]);
  });

  it('and the damaged tags themselves are not stored', () => {
    createOld(IDENTIFIED);
    run();
    expect(rowsIn(targetPath).map((row) => row.tags)).toEqual(['[]', '[]', '[]']);
  });

  it.each([
    // The redaction looks at 5,000 parts. It puts a marker in the place of what comes after them.
    ['5,000 objects', JSON.stringify(['harbour', ...Array.from({ length: 5000 }, () => ({})), 'pier']), ['harbour', 'pier'], 'CONFIDENTIAL'],
    ['a number named by its key', '["hr",{"ssn":123456789},"pier"]', ['hr', 'pier'], 'CONFIDENTIAL'],
    ['an identifier in a text, beside an object', '["NINO QQ123456C",{},"pier"]', ['NINO [REDACTED:ni-number]', 'pier'], 'CONFIDENTIAL'],
    ['a text that is a marker already', '["[REDACTED:unscanned]",5]', ['[REDACTED:unscanned]'], 'INTERNAL'],
    ['an object without a list', '{"ssn":123456789}', [], 'CONFIDENTIAL'],
    // As in 5.32.0 the redaction does not open this one, so the level stays. 5.32.0 also stored it as it was.
    ['a list encoded twice', JSON.stringify('["hr",{"ssn":123456789}]'), [], 'INTERNAL'],
  ])('of a list, only the entries that were text are stored: %s', (_name, tags, kept, level) => {
    createOld([GOOD, { uuid: 'd', title: 'Starter list', tags }]);
    run();
    expect(tagsIn(targetPath)).toEqual([GOOD.tags, JSON.stringify(kept)]);
    expect(rowsIn(targetPath)[1].sensitivity_level).toBe(level);
    expect(dropped).toBe(1);
  });

  it('the level stays after a later edit', async () => {
    const { closeDatabase, initDatabase } = await import('../../database/init.js');
    const { updateMemory } = await import('../../memory/store.js');
    createOld([{ uuid: 'e', title: 'Starter list', tags: '["hr",{"ssn":123456789}]' }]);
    run();
    const [{ id, tags, sensitivity_level }] = rowsIn(targetPath);
    expect([tags, sensitivity_level]).toEqual(['["hr"]', 'CONFIDENTIAL']);
    initDatabase(targetPath);
    try {
      updateMemory(id, { content: 'Ask at the desk.' });
    } finally {
      closeDatabase();
    }
    expect(rowsIn(targetPath)).toEqual([expect.objectContaining(
      { content: 'Ask at the desk.', tags: '["hr"]', sensitivity_level: 'CONFIDENTIAL' })]);
  });
});
