import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath } from 'url';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import Database from 'better-sqlite3';
import { saveAutoExtractedMemory } from '../../scripts/lib/save-memory.mjs';
import { emitRecallAudit } from '../../scripts/lib/recall-defence.mjs';

/**
 * Phase 2 of the attestation gap: the .mjs hook plane.
 *
 * On a real install the TOP audit source is hook:session-end-hook (5,973 rows)
 * — every one source_attested NULL, so the biggest single writer never accrues.
 * The hook identity is a string literal in package-shipped hook code, which is
 * attested by construction — but ONLY behind an allowlist clamp, because
 * saveAutoExtractedMemory is an importable shipped module whose opts.source is
 * otherwise a free string that would mint attested rows under any name.
 *
 * Polarity rule (the Phase 1 mute-lever lesson): out-of-allowlist sources get
 * undefined → NULL, NEVER false → 0. An explicit 0 under a real key is the
 * mute lever risk.ts's latest-non-null resolution hands to whoever writes it.
 */
describe('hook plane attestation', () => {
  const thisFile = fileURLToPath(import.meta.url);
  const repoRoot = path.resolve(path.dirname(thisFile), '..', '..');
  const schemaPath = path.join(repoRoot, 'src', 'database', 'schema.sql');

  let tempDir: string;

  beforeEach(() => {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-hook-attest-'));
  });

  afterEach(() => {
    fs.rmSync(tempDir, { recursive: true, force: true });
  });

  function freshDb(name: string): Database.Database {
    const db = new Database(path.join(tempDir, name));
    db.exec(fs.readFileSync(schemaPath, 'utf-8'));
    return db;
  }

  it('a known hook source writes an ATTESTED audit row', async () => {
    const db = freshDb('known.db');
    try {
      await saveAutoExtractedMemory(db, {
        title: 'Decision: chose Drizzle for the SaaS schema',
        content: 'After comparing Prisma and Kysely we decided Drizzle for the SaaS layer.',
        category: 'architecture',
        salience: 0.45,
        tags: ['auto-extracted'],
      }, 'shieldcortex', { source: 'session-end-hook' });

      const row = db.prepare(
        "SELECT source_attested FROM defence_audit WHERE source_identifier = 'session-end-hook' ORDER BY id DESC LIMIT 1",
      ).get() as { source_attested: number | null } | undefined;
      expect(row?.source_attested).toBe(1);
    } finally {
      db.close();
    }
  });

  it('every shipped hook identifier is allowlisted (session-end, pre-compact, stop, default)', async () => {
    for (const source of ['session-end-hook', 'pre-compact-hook', 'stop-hook', undefined]) {
      const db = freshDb(`each-${source ?? 'default'}.db`);
      try {
        await saveAutoExtractedMemory(db, {
          title: `Decision: fact for ${source ?? 'default'}`,
          content: 'A perfectly benign auto-extracted engineering fact for the allowlist sweep.',
          category: 'learning',
          salience: 0.4,
          tags: ['auto-extracted'],
        }, 'shieldcortex', source === undefined ? {} : { source });

        const row = db.prepare(
          'SELECT source_identifier, source_attested FROM defence_audit ORDER BY id DESC LIMIT 1',
        ).get() as { source_identifier: string; source_attested: number | null } | undefined;
        expect(row?.source_identifier).toBe(source ?? 'hook');
        expect(row?.source_attested).toBe(1);
      } finally {
        db.close();
      }
    }
  });

  it('an out-of-allowlist opts.source lands NULL — never 0, never 1', async () => {
    // saveAutoExtractedMemory ships in the package and is importable by any
    // same-user process; a free opts.source must not mint attested rows under
    // an arbitrary name (→ not 1), and must not write an explicit 0 that could
    // mute a real key via latest-non-null (→ not 0). NULL only.
    const db = freshDb('rogue.db');
    try {
      await saveAutoExtractedMemory(db, {
        title: 'Decision: rogue importer fact',
        content: 'Content written through the shipped module by an arbitrary importer.',
        category: 'learning',
        salience: 0.4,
        tags: ['auto-extracted'],
      }, 'shieldcortex', { source: 'victim-hook-name' });

      const row = db.prepare(
        "SELECT source_attested, firewall_result FROM defence_audit WHERE source_identifier = 'victim-hook-name' ORDER BY id DESC LIMIT 1",
      ).get() as { source_attested: number | null; firewall_result: string } | undefined;
      // firewall_result ALLOW + a stored memories row prove the REAL pipeline
      // ran — the writeFallbackAudit path (dist missing / pipeline throw) also
      // writes a NULL row, but as a BLOCK with nothing stored, so without
      // these two assertions this test passes vacuously off the fallback.
      expect(row).toMatchObject({ firewall_result: 'ALLOW', source_attested: null });
      const stored = db.prepare(
        "SELECT COUNT(*) AS c FROM memories WHERE source = 'hook:victim-hook-name'",
      ).get() as { c: number };
      expect(stored.c).toBe(1);
    } finally {
      db.close();
    }
  });

  it('the synthetic audit rows stay NULL deliberately (source pin)', () => {
    // The writer emits a synthetic BLOCK row in two situations, and NEITHER
    // may accrue full-weight risk against the hook's own identity:
    //   - writeFallbackAudit — the pipeline could not run (dist missing /
    //     pipeline throw), i.e. a self-inflicted packaging state;
    //   - writeRefusalAudit — the L2 provenance floor refused an auto-captured
    //     candidate, which is a claim about the CANDIDATE, not about the hook
    //     that carried it.
    // Both route through ONE INSERT (writeBlockAudit) so the two cannot drift,
    // and that INSERT must not carry source_attested (schema default NULL).
    // Textual pin on the shipped .mjs.
    const src = fs.readFileSync(path.join(repoRoot, 'scripts', 'lib', 'save-memory.mjs'), 'utf-8');
    const fnStart = src.indexOf('function writeBlockAudit');
    expect(fnStart).toBeGreaterThan(-1);
    const fnBody = src.slice(fnStart, src.indexOf('\n}', fnStart));
    // The INSERT itself must not carry the column (comments may discuss it).
    const insertStart = fnBody.indexOf('INSERT INTO defence_audit');
    expect(insertStart).toBeGreaterThan(-1);
    const insertStmt = fnBody.slice(insertStart, fnBody.indexOf(').run(', insertStart));
    expect(insertStmt).not.toContain('source_attested');
    // And the deliberate-NULL decision is documented where the next editor
    // will see it, so it isn't "fixed" into an accruing row later.
    expect(src.slice(0, fnStart + fnBody.length)).toMatch(/DELIBERATELY absent/);

    // There is exactly one INSERT into defence_audit in this file: a second
    // one is how a call site quietly grows its own attestation.
    expect(src.split('INSERT INTO defence_audit')).toHaveLength(2);
    for (const caller of ['function writeFallbackAudit', 'function writeRefusalAudit']) {
      const start = src.indexOf(caller);
      expect(start).toBeGreaterThan(-1);
      expect(src.slice(start, src.indexOf('\n}', start))).toContain('writeBlockAudit(db, {');
    }
  });

  it('the chained hook audit row keeps the same values, and no plain INSERT follows the chained write (#1140 source pin)', () => {
    // writeBlockAudit builds the row's values ONCE and hands that one object to
    // both writers: the chained writer, and the plain INSERT used only before a
    // chain exists. So the no-source_attested rule has to hold for that object
    // too. `operation` and `content_hash` stay absent as well: this row
    // describes no stored content.
    // Textual pin on the shipped .mjs.
    const src = fs.readFileSync(path.join(repoRoot, 'scripts', 'lib', 'save-memory.mjs'), 'utf-8');
    const fnStart = src.indexOf('function writeBlockAudit');
    expect(fnStart).toBeGreaterThan(-1);
    const fnBody = src.slice(fnStart, src.indexOf('\n}', fnStart));

    const valuesStart = fnBody.indexOf('const values = {');
    expect(valuesStart).toBeGreaterThan(-1);
    const valuesEnd = fnBody.indexOf('};', valuesStart);
    expect(valuesEnd).toBeGreaterThan(valuesStart);
    const valuesObj = fnBody.slice(valuesStart, valuesEnd);
    for (const column of ['source_attested', 'operation', 'content_hash']) {
      expect(valuesObj).not.toContain(column);
    }
    // Nothing adds a key to the object after it is built.
    expect(fnBody).not.toMatch(/\bvalues\.[A-Za-z_]+\s*=[^=]/);
    expect(fnBody).not.toMatch(/\bvalues\[[^\]]+\]\s*=[^=]/);
    expect(fnBody).not.toContain('Object.assign(values');

    // The chained writer gets exactly that object.
    const chainedCall = 'chain.insertChainedAuditRow(db, values);';
    const chainedWrite = fnBody.indexOf(chainedCall);
    expect(chainedWrite).toBeGreaterThan(valuesEnd);
    expect(fnBody.split('insertChainedAuditRow(db,')).toHaveLength(2);

    // The plain INSERT takes its columns from the same object, so it cannot
    // carry a column the chained row does not.
    const insertStart = fnBody.indexOf('INSERT INTO defence_audit');
    expect(insertStart).toBeGreaterThan(chainedWrite);
    const insertStmt = fnBody.slice(fnBody.lastIndexOf('const cols', insertStart), fnBody.indexOf(').run(', insertStart) + ').run(values)'.length);
    expect(insertStmt).toContain('const cols = Object.keys(values);');
    expect(insertStmt).toContain('${cols.join(\', \')}');
    expect(insertStmt).toContain(').run(values)');

    // No unchained fallback after a chained write: the branch that holds the
    // chained write leaves the function, whether the append worked or threw,
    // before the plain INSERT can be reached.
    const afterChained = fnBody.slice(chainedWrite + chainedCall.length, insertStart);
    const branchExit = afterChained.indexOf('\n    return;\n  }\n');
    expect(branchExit).toBeGreaterThan(-1);
    // Nothing between the chained write and that exit writes an audit row.
    expect(afterChained.slice(0, branchExit)).not.toMatch(/INSERT\s+INTO/i);
    expect(afterChained.slice(0, branchExit)).not.toContain('.run(');

    // After that exit, the plain INSERT sits behind the started-chain check,
    // in the same transaction: a started chain returns before the INSERT.
    const guarded = afterChained.slice(branchExit);
    const startedRead = guarded.indexOf('started = hasChainStarted(db);');
    const startedExit = guarded.indexOf("return 'chain-writer-unavailable';");
    expect(startedRead).toBeGreaterThan(-1);
    expect(startedExit).toBeGreaterThan(startedRead);
    expect(guarded.slice(startedRead, startedExit)).toContain('if (started) {');
    expect(guarded).toContain('db.transaction(() => {');
    // Both paths now own a write transaction. Pin each close relative to
    // its own opening so an early close on either path fails this check.
    const txOpen = 'db.transaction(() => {';
    const txClose = '}).immediate();';
    const chainedOpen = fnBody.indexOf('withGuardedAppend(db, (db) => {');
    expect(chainedOpen).toBeGreaterThan(valuesEnd);
    expect(chainedWrite).toBeGreaterThan(chainedOpen);
    const chainedClose = fnBody.indexOf('});', chainedOpen);
    expect(chainedClose).toBeGreaterThan(chainedWrite);

    // The guard now hands ownership of the real commit to the chain writer.
    const helperStart = src.indexOf('function withGuardedAppend(');
    expect(helperStart).toBeGreaterThan(-1);
    const helper = src.slice(helperStart, src.indexOf('\n}', helperStart));
    const begin = helper.indexOf("db.exec('BEGIN IMMEDIATE');");
    const guard = helper.indexOf('if (refuseOrphanedChainWrite(db)) {');
    const append = helper.indexOf('append(guardedDb);');
    expect(begin).toBeGreaterThan(-1);
    expect(guard).toBeGreaterThan(begin);
    expect(append).toBeGreaterThan(guard);
    expect(helper.slice(guard, append)).toMatch(/if \(refuseOrphanedChainWrite\(db\)\) \{\s*db.exec\('COMMIT'\);\s*return;/);
    expect(helper.slice(guard, append)).toMatch(/const result = fn\(\);\s*db.exec\('COMMIT'\);/);
    expect(helper.split("db.exec('COMMIT');")).toHaveLength(3);

    const fallbackOpen = fnBody.indexOf(txOpen, chainedClose);
    expect(fallbackOpen).toBeGreaterThan(chainedClose);
    expect(fnBody.indexOf('started = hasChainStarted(db);')).toBeGreaterThan(fallbackOpen);
    expect(fnBody.indexOf(txClose, fallbackOpen)).toBeGreaterThan(insertStart);
  });

  it('emitRecallAudit stamps attested=1 (hook:recall-defence is a code literal)', () => {
    const captured: Array<Record<string, unknown>> = [];
    const fakeLogAudit = jest.fn((entry: Record<string, unknown>) => {
      captured.push(entry);
      return 1;
    });
    emitRecallAudit(fakeLogAudit, {
      memoryId: 7,
      action: 'withheld',
      layer: 'trust',
      reason: 'below floor',
      project: 'shieldcortex',
    });
    expect(captured).toHaveLength(1);
    expect(captured[0]).toMatchObject({
      source_type: 'hook',
      source_identifier: 'recall-defence',
      source_attested: 1,
    });
  });
});
