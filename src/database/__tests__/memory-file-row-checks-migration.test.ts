/**
 * The memory-file row record gets its own table and two triggers that clear a
 * record when its row's text is stored. Opening an existing database creates
 * them and changes no stored row.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import Database from 'better-sqlite3';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { closeDatabase, getDatabase, initDatabase } from '../init.js';
import { getInlineSchema } from '../inline-schema.js';
import { runMigrations } from '../migrations.js';

const TABLE = 'memory_file_row_checks';
const TRIGGERS = [`${TABLE}_ai`, `${TABLE}_au`];
let dir: string;
let path: string;

const rowsOf = (db: Database.Database) => db.prepare(`
  SELECT *, hex(original_content) AS content_bytes, hex(original_title) AS title_bytes, hex(reason) AS reason_bytes
  FROM quarantine ORDER BY id
`).all();
const tableSql = (db: Database.Database) =>
  (db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?").get(TABLE) as { sql: string } | undefined)?.sql;
const triggersOf = (db: Database.Database) =>
  (db.prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND name LIKE ? ORDER BY name").all(`${TABLE}%`) as Array<{ name: string; sql: string }>)
    .map(({ name, sql }) => ({ name, sql: sql.replace(/\s+/g, ' ') }));
const dropAll = (db: Database.Database) =>
  db.exec(`${TRIGGERS.map((name) => `DROP TRIGGER IF EXISTS ${name};`).join('')} DROP TABLE IF EXISTS ${TABLE};`);

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'sc-rowchecks-'));
  path = join(dir, 'memories.db');
  closeDatabase();
  initDatabase(path);
  const db = getDatabase();
  const insert = db.prepare(`
    INSERT INTO quarantine (original_content, original_title, source_type, source_identifier, reason, firewall_result, status)
    VALUES (?, ?, ?, ?, 'held', 'QUARANTINE', ?)
  `);
  insert.run('Path: a\n\nContent excerpt:\nplain\u0000text \u{1F4E6}', 'Memory file: a.md', 'memory_file', 'a.md', 'pending');
  insert.run('Path: b\n\nContent excerpt:\nreviewed', 'Memory file: b.md', 'memory_file', 'b.md', 'rejected');
  insert.run('from an agent', null, 'agent', 'x', 'pending');
  // What a database made before this table existed looks like.
  dropAll(db);
  closeDatabase();
});

afterEach(() => {
  closeDatabase();
  rmSync(dir, { recursive: true, force: true });
});

describe('memory_file_row_checks migration', () => {
  it('adds an empty table and both triggers, and leaves every quarantine row as it was, however often it runs', () => {
    const raw = new Database(path);
    const before = rowsOf(raw);
    expect(before).toHaveLength(3);
    expect(tableSql(raw)).toBeUndefined();
    expect(triggersOf(raw)).toEqual([]);
    raw.close();

    let first: ReturnType<typeof triggersOf> | undefined;
    for (let run = 0; run < 2; run++) {
      initDatabase(path);
      const db = getDatabase();
      runMigrations(db);
      expect(tableSql(db)).toBeDefined();
      expect(triggersOf(db).map(({ name }) => name)).toEqual(TRIGGERS);
      expect(triggersOf(db)).toEqual(first ??= triggersOf(db));
      expect(rowsOf(db)).toEqual(before);
      expect(db.prepare(`SELECT COUNT(*) AS n FROM ${TABLE}`).get()).toEqual({ n: 0 });
      closeDatabase();
    }
  });

  it('the migration alone creates the table and the triggers a new database has', () => {
    initDatabase(':memory:');
    const db = getDatabase();
    const columns = () => db.pragma(`table_info(${TABLE})`);
    const fresh = columns();
    expect(fresh).toHaveLength(4);
    const freshTriggers = triggersOf(db);
    expect(freshTriggers.map(({ name }) => name)).toEqual(TRIGGERS);
    dropAll(db);
    runMigrations(db);
    expect(triggersOf(db)).toEqual(freshTriggers);
    expect(columns()).toEqual(fresh);
    expect(db.pragma(`foreign_key_list(${TABLE})`)).toMatchObject([{ table: 'quarantine', on_delete: 'CASCADE' }]);

    const inline = new Database(':memory:');
    inline.exec(getInlineSchema());
    expect(triggersOf(inline)).toEqual(freshTriggers);
    inline.close();
  });
});
