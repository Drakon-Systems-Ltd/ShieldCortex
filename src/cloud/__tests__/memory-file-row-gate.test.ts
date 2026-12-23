/**
 * Memory-file text is cleaned before it is shortened, a local record says
 * whether the scan could rule out a recognised credential, and the shared sync
 * gate uses that record. Real scan, real queue, real review functions, real gate.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { createHash } from 'node:crypto';
import { rmSync } from 'node:fs';
import { closeDatabase, getDatabase, initDatabase } from '../../database/init.js';
import { approveQuarantineItem, rejectQuarantineItem } from '../../defence/quarantine/review.js';
import { expireQuarantineItems } from '../../defence/quarantine/auto-expire.js';
import { readMemoryFileRowCheck } from '../../defence/quarantine/memory-file-row-checks.js';
import { queueMemoryFileScanFindings } from '../../audit/memory-scanner.js';
import type { CloudSyncControls } from '../config.js';
import {
  isHeldForScan,
  prepareQuarantineSyncPayload,
  quarantineRowToSyncEntry,
  reconstructQuarantineSensitivity,
} from '../quarantine-sync.js';
import {
  FLAG_LINE,
  GITHUB,
  GOOGLE,
  LIMIT,
  LINE,
  LONG_KEY,
  MemoryHome,
  POSITIONS,
  asEarlierRow,
  deleteAuditEntry,
  earlierForm,
  fileWith,
  keyPartIn,
  rewrittenByEarlierVersion,
  rowById,
  rowFor,
  type Row,
} from './memory-file-row-fixture.js';

const controls = (over: Partial<CloudSyncControls> = {}): CloudSyncControls => ({
  projectMode: 'all',
  projects: [],
  contentMode: 'full',
  excludeSensitive: true,
  ...over,
});
const gate = (row: Record<string, unknown>, over: Partial<CloudSyncControls> = {}) =>
  prepareQuarantineSyncPayload(quarantineRowToSyncEntry(row), controls(over));

const recordOf = (id: number) => getDatabase()
  .prepare('SELECT credential_found, content_digest FROM memory_file_row_checks WHERE quarantine_id = ?')
  .get(id) as { credential_found: number; content_digest: string } | undefined;
const sha256 = (text: string) => createHash('sha256').update(text).digest('hex');
const windowOf = (id: number) => (getDatabase()
  .prepare('SELECT window_digest FROM memory_file_row_checks WHERE quarantine_id = ?')
  .get(id) as { window_digest: string }).window_digest;
const IDENTIFIER = ['123', '45', '6789'].join('-');

const KEYS = [['Google', GOOGLE], ['GitHub', GITHUB]] as const;
const CASES = KEYS.flatMap(([name, key]) =>
  (Object.keys(POSITIONS) as Array<keyof typeof POSITIONS>).flatMap((where) =>
    (['present', 'deleted'] as const).map((audit) => ({ name, key, where, audit }))));

const originalPIIFlag = process.env.SHIELDCORTEX_PII_REDACTION;
let home: MemoryHome;

beforeEach(() => {
  delete process.env.SHIELDCORTEX_PII_REDACTION;
  closeDatabase();
  initDatabase(':memory:');
  home = new MemoryHome();
});

afterEach(() => {
  closeDatabase();
  rmSync(home.root, { recursive: true, force: true });
  if (originalPIIFlag === undefined) delete process.env.SHIELDCORTEX_PII_REDACTION;
  else process.env.SHIELDCORTEX_PII_REDACTION = originalPIIFlag;
});

describe('memory-file text is cleaned before it is shortened', () => {
  it.each(CASES)('case %#: a file with a credential is held by default', ({ key, where, audit }) => {
    let row = home.queued('note.md', fileWith(key, POSITIONS[where](key)));
    if (audit === 'deleted') row = deleteAuditEntry(row);

    expect(keyPartIn(JSON.stringify(row), key)).toBeNull();
    expect(['CONFIDENTIAL', 'RESTRICTED']).toContain(reconstructQuarantineSensitivity(row));
    expect(gate(row)).toBeNull();
  });

  it.each(CASES)('case %#: after opting in, the row is sent with markers', ({ key, where, audit }) => {
    let row = home.queued('note.md', fileWith(key, POSITIONS[where](key)));
    if (audit === 'deleted') row = deleteAuditEntry(row);

    const payload = gate(row, { excludeSensitive: false });
    expect(payload).not.toBeNull();
    expect(keyPartIn(JSON.stringify(payload), key)).toBeNull();
    expect(payload).not.toHaveProperty('memory_file_row');
  });

  it('a personal identifier near the limit is stored only as a marker', () => {
    const value = ['123', '45', '6789'].join('-');
    for (let kept = 1; kept < value.length; kept++) {
      const row = home.queued(`id-${kept}.md`, fileWith(value, LIMIT - kept, FLAG_LINE));
      const stored = row.original_content.slice(row.original_content.indexOf('The build account uses '));
      expect(stored).not.toMatch(/\d/);
    }
  });

  it('the personal-data opt-out leaves identifiers as they are and still cleans credentials', () => {
    process.env.SHIELDCORTEX_PII_REDACTION = 'off';
    const value = ['123', '45', '6789'].join('-');
    const row = home.queued('off.md', `${FLAG_LINE}SSN ${value}\nkey ${GITHUB}\n`);
    expect(row.original_content).toContain(value);
    expect(keyPartIn(row.original_content, GITHUB)).toBeNull();
  });

  it.each([
    ['[REDACTED:ssn]', ['123', '45', '6789'].join('-')],
    ['[REDACTED-api_key-github]', GITHUB],
  ])('a %s marker on the limit is kept whole or left out whole', (marker, value) => {
    for (let kept = 1; kept <= marker.length; kept++) {
      const row = home.queued(`m-${kept}.md`, fileWith(value, LIMIT - kept, FLAG_LINE));
      const excerpt = row.original_content
        .slice(row.original_content.indexOf('Content excerpt:\n'))
        .replace('\n[truncated]', '');
      expect(excerpt.split(marker).join('')).not.toContain('[');
      expect(excerpt.includes(marker)).toBe(kept === marker.length);
    }
  });

  it.each(['Zb4Kd8', GITHUB].map((end) => ({ end })))('personal data and a connection string are both stored as markers, case %#', ({ end }) => {
    const id = ['123', '45', '6789'].join('-');
    const password = ['Wq7Lm2pRt9x', end].join('#');
    const url = ['postgres', '://svc:', password, '@db.example.com/app'].join('');
    const row = home.queued('both.md', `${FLAG_LINE}SSN ${id}, mail jo@example.org\n${url}\n`);
    expect(row.original_content).toContain('SSN [REDACTED:ssn], mail [REDACTED:email]\n[REDACTED-connection_string-postgres]');
    expect(keyPartIn(row.original_content, password)).toBeNull();
    expect(row.original_content).not.toContain('example.com');
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  it('contact details are cleaned when the file holds an identifier and a credential', () => {
    const id = ['123', '45', '6789'].join('-');
    const row = home.queued('inside.md', `${FLAG_LINE}API_SECRET=${id}\nmail jo@example.org\n`);
    expect(row.original_content).not.toContain(id);
    expect(row.original_content).not.toContain('jo@example.org');
  });

  it.each([
    ['an at sign', GITHUB, '@'],
    ['a wide at sign', GITHUB, '\uFF20'],
    ['an invisible character before the at sign', GITHUB, '\u200B@'],
    ['a longer value', LONG_KEY, '@'],
  ])('an address beside a credential marker is cleaned whole; the opt-out leaves it as it is: %s', (_what, key, at) => {
    const domain = 'corp-example.org';
    const text = `${FLAG_LINE}SSN ${IDENTIFIER}\nmail ${key}${at}${domain} today\n`;
    const row = home.queued('address.md', text);
    expect(keyPartIn(row.original_content, key)).toBeNull();
    expect(row.original_content).not.toContain(domain);
    expect(row.original_content).toMatch(/mail \[REDACTED-[^\]]+\]\[REDACTED:email\] today/);
    expect(recordOf(row.id)?.credential_found).toBe(1);

    process.env.SHIELDCORTEX_PII_REDACTION = 'off';
    const off = home.queued('address-off.md', text).original_content;
    expect(keyPartIn(off, key)).toBeNull();
    expect(off).toContain(`]${at}${domain} today`);
  });

  it.each([GITHUB, LONG_KEY].map((key) => ({ key })))('the sanitised view is cleaned and recorded too, case %#', ({ key }) => {
    const left: number[] = [];
    for (let at = 1; at < key.length; at++) {
      const row = home.queued(`control-${at}.md`, `${FLAG_LINE}key ${key.slice(0, at)}\u0001${key.slice(at)}\n`);
      const payload = gate(row, { excludeSensitive: false });
      expect(payload).not.toBeNull();
      expect(recordOf(row.id)?.credential_found).toBe(1);
      if (keyPartIn(JSON.stringify(row), key) || keyPartIn(JSON.stringify(payload), key)) left.push(at);
    }
    expect(left).toEqual([]);
  }, 60_000);

  it('personal data is cleaned in the sanitised view when that view is used', () => {
    const spaced = `${IDENTIFIER.slice(0, 5)}\u0001${IDENTIFIER.slice(5)}`;
    const key = `${GITHUB.slice(0, 20)}\u0001${GITHUB.slice(20)}`;
    for (let kept = 0; kept <= spaced.length + 1; kept++) {
      const name = `view-${kept}.md`;
      home.write(name, `${fileWith(spaced, LIMIT - kept, FLAG_LINE)}key ${key}\n`);
      const { contentExcerpt } = home.scanned(name).files[0];
      expect(contentExcerpt.slice(contentExcerpt.indexOf('The build account uses '))).not.toMatch(/\d/);
    }
  });

  it('ordinary words keep their spelling beside a key', () => {
    const words = 'The \uFB01ne print is on shelf \u2163.';
    const row = home.queued('words.md', `${FLAG_LINE}${words}\nkey ${GITHUB}\n`);
    expect(row.original_content).toContain(`${words}\nkey [REDACTED-api_key-github]`);
  });

  it('the scan result carries the cleaned text and nothing about the full text', () => {
    home.write('note.md', fileWith(GOOGLE, POSITIONS.across(GOOGLE)));
    const result = home.scanned('note.md');
    expect(keyPartIn(JSON.stringify(result), GOOGLE)).toBeNull();
    expect(JSON.stringify(result)).not.toMatch(/credentialFound|earlierExcerpt|windowDigest/);
  });
});

describe('the record kept beside a memory-file row', () => {
  it('says yes for a credential anywhere in the full text, and belongs to the stored text', () => {
    const row = home.queued('note.md', fileWith(GOOGLE, POSITIONS.after()));
    expect(recordOf(row.id)).toEqual({ credential_found: 1, content_digest: sha256(row.original_content) });
  });

  it('says yes when the decoded text shows a credential; the stored text is as before', () => {
    const encoded = [...GITHUB].map((char) => `%${char.charCodeAt(0).toString(16)}`).join('');
    const text = `${FLAG_LINE}note ${encoded}\n`;
    const row = home.queued('encoded.md', text);
    expect(row.original_content).toBe(earlierForm(row, text));
    expect(recordOf(row.id)?.credential_found).toBe(1);
    expect(gate(row)).toBeNull();
  });

  it('is replaced with the row when the file is scanned again', () => {
    const first = home.queued('note.md', fileWith(GOOGLE, POSITIONS.before()));
    const second = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    expect(second.id).toBe(first.id);
    expect(recordOf(second.id)).toEqual({ credential_found: 0, content_digest: sha256(second.original_content) });
  });

  it('matches the stored text when the limit falls inside a wide character', () => {
    const row = home.queued('wide.md', `${FLAG_LINE}${'\u{1F4E6}'.repeat(LIMIT)}`);
    expect(recordOf(row.id)?.content_digest).toBe(sha256(row.original_content));
    expect(gate(row)).not.toBeNull();
  });

  it('is not made for a scan result that did not come from a scan, so the row is held', () => {
    home.write('note.md', `${FLAG_LINE}${LINE}`);
    const copy = JSON.parse(JSON.stringify(home.scanned('note.md')));
    const id = queueMemoryFileScanFindings(copy).items[0].quarantineId as number;
    expect(recordOf(id)).toBeUndefined();
    expect(gate(rowById(id), { excludeSensitive: false })).toBeNull();
  });

  it('goes when its pending row is updated from a result that did not come from a scan', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    expect(recordOf(row.id)?.credential_found).toBe(0);
    const copy = JSON.parse(JSON.stringify(home.scanned('note.md')));
    expect(queueMemoryFileScanFindings(copy)).toMatchObject({ updated: 1, items: [{ quarantineId: row.id }] });
    expect(recordOf(row.id)).toBeUndefined();
    expect(gate(rowById(row.id), { excludeSensitive: false })).toBeNull();
  });

  it('counts as missing when its answer is neither yes nor no', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    expect(gate(row)).not.toBeNull();
    getDatabase().pragma('ignore_check_constraints = ON');
    getDatabase().prepare('UPDATE memory_file_row_checks SET credential_found = 2').run();
    expect(gate(row, { excludeSensitive: false })).toBeNull();
  });

  it.each<[string, (id: number) => void]>([
    ['has other text', (id) => { getDatabase().prepare("UPDATE quarantine SET original_content = original_content || 'x' WHERE id = ?").run(id); }],
    ['has another source type', (id) => { getDatabase().prepare("UPDATE quarantine SET source_type = 'cli' WHERE id = ?").run(id); }],
    ['is gone', (id) => { getDatabase().prepare('DELETE FROM quarantine WHERE id = ?').run(id); }],
  ])('does not speak for a copy of the row when the stored row %s', (_what, change) => {
    const copy = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    expect(gate(copy)).not.toBeNull();
    change(copy.id);
    expect(gate(copy, { excludeSensitive: false })).toBeNull();
    expect(readMemoryFileRowCheck(copy)).toEqual({ pending: false, credential: 'missing' });
  });

  it('says yes, and the text is withheld, when the checks could not run', () => {
    home.write('note.md', `${FLAG_LINE}${LINE}`);
    const normalize = jest.spyOn(String.prototype, 'normalize').mockImplementation(() => { throw new Error('unavailable'); });
    const quiet = jest.spyOn(console, 'error').mockImplementation(() => {});
    let result;
    try {
      result = home.scanned('note.md');
    } finally {
      normalize.mockRestore();
      quiet.mockRestore();
    }
    const id = queueMemoryFileScanFindings(result).items[0].quarantineId as number;
    expect(recordOf(id)?.credential_found).toBe(1);
    expect(rowById(id).original_content).toContain('[content withheld: it could not be cleaned]');
    expect(rowById(id).original_content).not.toContain(LINE.trim());
  });

  it('goes with its row', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    getDatabase().prepare('DELETE FROM quarantine WHERE id = ?').run(row.id);
    expect(recordOf(row.id)).toBeUndefined();
  });
});

describe('rows without a matching record are held until the file is scanned again', () => {
  const raw = fileWith(GOOGLE, POSITIONS.across(GOOGLE));
  const HELD: Array<[string, () => Row]> = [
    ['no record', () => asEarlierRow(home.queued('note.md', raw), raw)],
    ['a record for other text', () => rewrittenByEarlierVersion(home.queued('note.md', `${FLAG_LINE}${LINE}`), raw)],
  ];

  it.each(HELD)('%s: held in full mode with either setting', (_name, make) => {
    const row = make();
    expect(row.status).toBe('pending');
    expect(gate(row)).toBeNull();
    expect(gate(row, { excludeSensitive: false })).toBeNull();
  });

  it.each(HELD)('%s: metadata mode follows the existing rules and holds no stored text', (_name, make) => {
    const payload = gate(make(), { contentMode: 'metadata', excludeSensitive: false });
    expect(payload).toMatchObject({ content_redacted: true, original_title: '[Metadata only]' });
    expect(JSON.stringify(payload)).not.toContain(LINE.trim());
    expect(keyPartIn(JSON.stringify(payload), GOOGLE)).toBeNull();
  });

  it('a record that cannot be read: held', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    getDatabase().exec('DROP TABLE memory_file_row_checks');
    expect(gate(row, { excludeSensitive: false })).toBeNull();
  });

  it('a new scan of a clean file releases the row', () => {
    const text = `${FLAG_LINE}${LINE}`;
    const row = asEarlierRow(home.queued('note.md', text), text);
    expect(gate(row)).toBeNull();
    home.scan();
    expect(gate(rowById(row.id))).not.toBeNull();
  });

  it('a new scan does not release the row when the file is back to text already reviewed; a review closes it', () => {
    const text = `${FLAG_LINE}${LINE}`;
    const changed = `${text}${LINE}`;
    rejectQuarantineItem(home.queued('note.md', text).id);
    const row = asEarlierRow(home.queued('note.md', changed), changed);

    home.write('note.md', text);
    expect(home.scan()).toMatchObject({ created: 0, updated: 0, skippedReviewed: 1 });
    expect(rowById(row.id).status).toBe('pending');
    expect(gate(rowById(row.id), { excludeSensitive: false })).toBeNull();

    rejectQuarantineItem(row.id);
    expect(rowById(row.id).status).toBe('rejected');
  });
});

describe('the gate reads the row when it decides', () => {
  const withKey = fileWith(GOOGLE, POSITIONS.across(GOOGLE));
  const plain = `${FLAG_LINE}${LINE}`;
  const setRecord = (id: number, value: number) => getDatabase()
    .prepare('UPDATE memory_file_row_checks SET credential_found = ? WHERE quarantine_id = ?').run(value, id);

  it('the entry says only which row it is and the status it was read with', () => {
    const row = home.queued('note.md', plain);
    expect(quarantineRowToSyncEntry(row).memory_file_row).toEqual({ id: row.id, status: 'pending' });
  });

  it.each<[string, string, (id: number) => void]>([
    ['approved', withKey, (id) => { approveQuarantineItem(id); }],
    ['rejected', withKey, (id) => { rejectQuarantineItem(id); }],
    ['rewritten', plain, (id) => { getDatabase().prepare("UPDATE quarantine SET original_content = original_content || 'x' WHERE id = ?").run(id); }],
    ['deleted', plain, (id) => { getDatabase().prepare('DELETE FROM quarantine WHERE id = ?').run(id); }],
  ])('an entry made while the row was pending is held in full mode once the row is %s', (_what, text, change) => {
    const row = home.queued('note.md', text);
    const entry = quarantineRowToSyncEntry(row);
    expect(prepareQuarantineSyncPayload(entry, controls({ excludeSensitive: false }))).not.toBeNull();
    change(row.id);
    for (const excludeSensitive of [true, false]) {
      expect(prepareQuarantineSyncPayload(entry, controls({ excludeSensitive }))).toBeNull();
    }
  });

  it.each(['full', 'metadata'] as const)('an entry made from a record of no is held by default once the record is a yes (%s mode)', (contentMode) => {
    const row = home.queued('note.md', plain);
    const entry = quarantineRowToSyncEntry(row);
    expect(prepareQuarantineSyncPayload(entry, controls({ contentMode }))).not.toBeNull();
    setRecord(row.id, 1);
    expect(prepareQuarantineSyncPayload(entry, controls({ contentMode }))).toBeNull();
  });

  it('an entry counts as waiting for a scan once its record is gone', () => {
    const row = home.queued('note.md', plain);
    const entry = quarantineRowToSyncEntry(row);
    expect(isHeldForScan(entry, controls())).toBe(false);
    getDatabase().prepare('DELETE FROM memory_file_row_checks WHERE quarantine_id = ?').run(row.id);
    expect(isHeldForScan(entry, controls())).toBe(true);
  });

  it('an entry of another source type never causes a read', () => {
    const row = home.queued('note.md', plain);
    const entry = { ...quarantineRowToSyncEntry(row), source_type: 'cli', memory_file_row: { id: row.id, status: 'pending' } };
    const prepare = jest.spyOn(getDatabase(), 'prepare');
    try {
      const payload = prepareQuarantineSyncPayload(entry, controls());
      expect(isHeldForScan(entry, controls())).toBe(false);
      expect(payload).not.toBeNull();
      expect(payload).not.toHaveProperty('memory_file_row');
      expect(prepare).not.toHaveBeenCalled();
    } finally {
      prepare.mockRestore();
    }
  });
});

describe('a memory-file entry with no row reference', () => {
  it.each([true, false])('is held in full mode (excludeSensitive: %p); metadata mode is as before', (excludeSensitive) => {
    const { memory_file_row: reference, ...entry } = quarantineRowToSyncEntry(home.queued('note.md', `${FLAG_LINE}${LINE}`));
    expect(prepareQuarantineSyncPayload({ ...entry, memory_file_row: reference }, controls({ excludeSensitive }))).not.toBeNull();
    expect(prepareQuarantineSyncPayload(entry, controls({ excludeSensitive }))).toBeNull();
    expect(prepareQuarantineSyncPayload(entry, controls({ excludeSensitive, contentMode: 'metadata' })))
      .toMatchObject({ content_redacted: true });
  });
});

describe('everything else is unchanged', () => {
  it('a flagged file with no credential keeps its level, its text and its eligibility', () => {
    const text = `${FLAG_LINE}${LINE.repeat(200)}`;
    const row = home.queued('clean.md', text);
    expect(row.original_content).toBe(earlierForm(row, text));
    // The stored text names the file's path, so the level is compared with the
    // same row under another source type and never with a level by name.
    const level = reconstructQuarantineSensitivity({ ...row, source_type: 'cli' });
    expect(reconstructQuarantineSensitivity(row)).toBe(level);
    expect(gate(row)).toMatchObject({ original_content: row.original_content, sensitivity_level: level });
    approveQuarantineItem(row.id);
    expect(gate(rowById(row.id))).toMatchObject({ original_content: row.original_content });
  });

  it.each(['agent', 'cli', 'web', 'unknown'])('a %s row with no record is sent as before, pending or reviewed', (sourceType) => {
    const row = {
      id: 1, original_content: `note ${GITHUB}`, original_title: 'note', source_type: sourceType,
      source_identifier: 'x', reason: 'held', threat_indicators: '[]', anomaly_score: 0.5, firewall_result: 'QUARANTINE',
    };
    for (const status of ['pending', 'approved', undefined]) {
      expect(gate({ ...row, status }, { excludeSensitive: false }))
        .toMatchObject({ original_content: 'note [REDACTED-api_key-github]', source_type: sourceType });
    }
  });
});

describe('files already reviewed', () => {
  const raw = fileWith(GOOGLE, POSITIONS.across(GOOGLE));

  it.each(['earlier', 'current'])('an unchanged file reviewed in the %s form does not come back; a changed one does', (form) => {
    let row = home.queued('note.md', raw);
    if (form === 'earlier') row = asEarlierRow(row, raw);
    rejectQuarantineItem(row.id);

    expect(home.scan()).toMatchObject({ created: 0, updated: 0, skippedReviewed: 1 });
    expect(rowFor(String(row.source_identifier)).id).toBe(row.id);

    home.write('note.md', raw.replace('twelve', 'eleven'));
    expect(home.scan()).toMatchObject({ created: 1, skippedReviewed: 0 });
  });

  it.each(['earlier', 'current'])('an ordinary edit near the limit brings a file reviewed in the %s form back; the unchanged file stays reviewed', (form) => {
    const contacts = `${FLAG_LINE}SSN ${IDENTIFIER}\n${'a@b.co '.repeat(40)}\n${LINE.repeat(200)}`;
    const file = (word: string) => `${contacts.slice(0, LIMIT - 100)} ${word} ${LINE.repeat(40)}`;
    let row = home.queued('note.md', file('alpha'));
    if (form === 'earlier') row = asEarlierRow(row, file('alpha'));
    rejectQuarantineItem(row.id);

    expect(home.scan()).toMatchObject({ created: 0, updated: 0, skippedReviewed: 1 });

    home.write('note.md', file('omega'));
    expect(home.scan()).toMatchObject({ created: 1, skippedReviewed: 0 });
  });

  const besideKey = (words: string) => `${FLAG_LINE}key ${GITHUB.slice(0, 20)}\u0001${GITHUB.slice(20)}\n${words}\n`;
  const shelves = Array.from({ length: 400 }, (_, i) => `shelf${i}`).join('","');
  const contacts = Array.from({ length: 40 }, () => 'a@b.co').join('","');
  const json = `{"note":"${FLAG_LINE.trim()}","ssn":"${IDENTIFIER}","mail":["${contacts}"],"items":["${shelves}"]}`;
  const jsonWith = (word: string) => `${json.slice(0, LIMIT - 100)}${word}${json.slice(LIMIT - 100 + word.length)}`;

  const start = `${FLAG_LINE}SSN ${IDENTIFIER}\n${'a@b.co '.repeat(40)}\n`;
  const runWith = (word: string) => `${`${start}${LINE.repeat(200)}`.slice(0, LIMIT - 56)} path/${'d'.repeat(40)}${word}/end/of/the/path/name\n${LINE.repeat(10)}`;
  const spacedJsonWith = (word: string) => `${json.slice(0, LIMIT - 170)}", "${json.slice(LIMIT - 170, LIMIT - 96)}${word}${json.slice(LIMIT - 96 + word.length)}`;

  const besideTypedMarker = (word: string) => `${FLAG_LINE}SSN ${IDENTIFIER}\nkey ${GITHUB}@corp-example.org\nsee [REDACTED-sample]\uFF20${word}.example here\n`;

  it('text beside a marker written in the file is kept, and an address beside a cleaned credential is still cleaned', () => {
    const row = home.queued('typed.md', besideTypedMarker('west'));
    expect(row.original_content).toContain('see [REDACTED-sample]\uFF20west.example here');
    expect(row.original_content).not.toContain('corp-example.org');
  });

  it('the edits below are inside the first characters of the file', () => {
    expect(runWith('omega').indexOf('omega')).toBe(LIMIT - 10);
    expect(spacedJsonWith('catalogue-A').lastIndexOf(' ', LIMIT)).toBe(LIMIT - 168);
    expect(spacedJsonWith('catalogue-A').indexOf('catalogue-A')).toBe(LIMIT - 92);
  });

  it.each([
    ['a word with a joined letter', besideKey('The fine print is here.'), besideKey('The \uFB01ne print is here.')],
    ['a raised digit', besideKey('Room 10\u00B2 is open.'), besideKey('Room 102 is open.')],
    ['one more control character', besideKey('Room is open.'), besideKey('Room is\u0002 open.')],
    ['text without whitespace', jsonWith('alpha'), jsonWith('omega')],
    ['an unbroken run across the limit', runWith('alpha'), runWith('omega')],
    ['a field after the last space', spacedJsonWith('catalogue-A'), spacedJsonWith('catalogue-B')],
    ['a word beside a marker written in the file', besideTypedMarker('west'), besideTypedMarker('east')],
  ])('an edit brings a reviewed file back, the unchanged file stays reviewed: %s', (_what, before, after) => {
    rejectQuarantineItem(home.queued('note.md', before).id);
    expect(home.scan()).toMatchObject({ created: 0, updated: 0, skippedReviewed: 1 });
    home.write('note.md', after);
    expect(home.scan()).toMatchObject({ created: 1, skippedReviewed: 0 });
  });

  it('the digest used to compare files does not change with a cleaned value', () => {
    const file = (mail: string, key: string) =>
      `${FLAG_LINE}mail ${mail}\nkey ${key}\n${LINE.repeat(130)}SSN ${IDENTIFIER}\n`;
    const first = home.queued('one.md', file('jo@example.org', GITHUB));
    const other = `${GITHUB.slice(0, 10)}${GITHUB.slice(10).split('').reverse().join('')}`;
    // Same length, so both windows end at the same place in the file.
    const second = home.queued('two.md', file('al@example.org', other));
    expect(windowOf(second.id)).toBe(windowOf(first.id));
  });

  it('skipping a reviewed file makes no record for the reviewed row', () => {
    const row = asEarlierRow(home.queued('note.md', raw), raw);
    rejectQuarantineItem(row.id);
    home.scan();
    expect(recordOf(row.id)).toBeUndefined();
  });
});

describe('a review is never a reason to send stored text', () => {
  const raw = fileWith(GOOGLE, POSITIONS.across(GOOGLE));
  const ROWS: Array<[string, () => Row]> = [
    ['no record', () => asEarlierRow(home.queued('note.md', raw), raw)],
    ['a record for other text', () => rewrittenByEarlierVersion(home.queued('note.md', `${FLAG_LINE}${LINE}`), raw)],
    ['a record of yes', () => home.queued('note.md', raw)],
  ];
  const REVIEWS: Array<[string, (id: number) => void]> = [
    ['approved', (id) => { approveQuarantineItem(id); }],
    ['rejected', (id) => { rejectQuarantineItem(id); }],
    ['expired', (id) => {
      getDatabase().prepare("UPDATE quarantine SET expires_at = datetime('now', '-1 day') WHERE id = ?").run(id);
      expireQuarantineItems();
    }],
  ];
  const MATRIX = ROWS.flatMap(([what, make]) => REVIEWS.map(([status, review]) => ({ what, make, status, review })));

  it.each(MATRIX)('$what, $status: no payload in full mode, no stored text in metadata mode, same after a rescan', ({ make, status, review }) => {
    const pending = make();
    review(pending.id);
    const check = () => {
      const row = rowById(pending.id);
      expect(row.status).toBe(status);
      expect(gate(row)).toBeNull();
      expect(gate(row, { excludeSensitive: false })).toBeNull();
      for (const excludeSensitive of [true, false]) {
        const sent = JSON.stringify(gate(row, { contentMode: 'metadata', excludeSensitive }));
        expect(sent).not.toContain(LINE.trim());
        expect(keyPartIn(sent, GOOGLE)).toBeNull();
      }
    };
    check();
    home.scan();
    check();
  });

  it.each([undefined, null, '', 'Pending', 'other'])('status %p is not pending', (status) => {
    expect(gate({ ...home.queued('note.md', raw), status }, { excludeSensitive: false })).toBeNull();
  });

  it('a row read before its review is treated as reviewed', () => {
    const before = home.queued('note.md', raw);
    expect(gate(before, { excludeSensitive: false })).not.toBeNull();
    approveQuarantineItem(before.id);
    expect(gate(before, { excludeSensitive: false })).toBeNull();
  });

  it.each(REVIEWS)('%s: the record is left as it was', (_status, review) => {
    const row = home.queued('note.md', raw);
    const before = recordOf(row.id);
    review(row.id);
    expect(before).toBeDefined();
    expect(recordOf(row.id)).toEqual(before);
  });
});
