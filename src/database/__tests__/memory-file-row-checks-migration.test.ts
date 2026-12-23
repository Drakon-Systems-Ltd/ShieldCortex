/**
 * The memory-file row record gets its own table. Opening an existing database
 * creates the table and changes no stored row.
 */
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import Database from 'better-sqlite3';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { closeDatabase, getDatabase, initDatabase } from '../init.js';
import { runMigrations } from '../migrations.js';

const TABLE = 'memory_file_row_checks';
let dir: string;
let path: string;

const rowsOf = (db: Database.Database) => db.prepare(`
  SELECT *, hex(original_content) AS content_bytes, hex(original_title) AS title_bytes, hex(reason) AS reason_bytes
  FROM quarantine ORDER BY id
`).all();
const tableSql = (db: Database.Database) =>
  (db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?").get(TABLE) as { sql: string } | undefined)?.sql;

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
  db.exec(`DROP TABLE IF EXISTS ${TABLE}`);
  closeDatabase();
});

afterEach(() => {
  closeDatabase();
  rmSync(dir, { recursive: true, force: true });
});

describe('memory_file_row_checks migration', () => {
  it('adds an empty table and leaves every quarantine row as it was, however often it runs', () => {
    const raw = new Database(path);
    const before = rowsOf(raw);
    expect(before).toHaveLength(3);
    expect(tableSql(raw)).toBeUndefined();
    raw.close();

    for (let run = 0; run < 2; run++) {
      initDatabase(path);
      const db = getDatabase();
      runMigrations(db);
      expect(tableSql(db)).toBeDefined();
      expect(rowsOf(db)).toEqual(before);
      expect(db.prepare(`SELECT COUNT(*) AS n FROM ${TABLE}`).get()).toEqual({ n: 0 });
      closeDatabase();
    }
  });

  it('the migration alone creates the table a new database has', () => {
    initDatabase(':memory:');
    const db = getDatabase();
    const columns = () => db.pragma(`table_info(${TABLE})`);
    const fresh = columns();
    expect(fresh).toHaveLength(4);
    db.exec(`DROP TABLE ${TABLE}`);
    runMigrations(db);
    expect(columns()).toEqual(fresh);
    expect(db.pragma(`foreign_key_list(${TABLE})`)).toMatchObject([{ table: 'quarantine', on_delete: 'CASCADE' }]);
  });
});
