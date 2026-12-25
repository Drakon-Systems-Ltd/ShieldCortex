/**
 * Memory-file text is cleaned before it is shortened, a local record says
 * whether the checks finished without finding a recognised credential, and the
 * shared sync gate uses that record. Real scan, real queue, real review
 * functions, real gate.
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

describe('encoded text in the kept part of a file', () => {
  const ACCESS_ID = ['AK', 'IA', 'SAMPLE', 'KEYFOR', 'TEST'].join('');
  const HARMLESS = 'box box box box box box box ';
  const base64 = (text: string) => Buffer.from(text).toString('base64');
  const hex = (text: string) => Buffer.from(text).toString('hex');
  const percent = (text: string) => hex(text).replace(/../g, '%$&');
  const ENCODINGS = [
    { name: 'base64', encode: base64 },
    { name: 'hex', encode: hex },
    { name: 'percent', encode: percent },
  ];
  const queuedWith = (text: string) => home.queued('encoded.md', `${FLAG_LINE}${LINE}${text}\n${LINE}`);

  it.each(ENCODINGS)('$name: the record says yes for the second encoded value of a file', ({ encode }) => {
    const row = queuedWith(`first ${encode(HARMLESS)}\nsecond ${encode(ACCESS_ID)}`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  it.each(ENCODINGS)('$name: a value is read to its end', ({ encode }) => {
    // More than 100 characters, in no repeating order.
    const start = Array.from({ length: 120 }, (_, i) => 'ox'[((i * i) >> 3) & 1]).join('');
    expect(recordOf(queuedWith(`note ${encode(`${start} box`)}`).id)?.credential_found).toBe(0);
    expect(recordOf(queuedWith(`note ${encode(`${start} ${ACCESS_ID}`)}`).id)?.credential_found).toBe(1);
  });

  it.each(ENCODINGS)('$name: the record says yes for a value that goes on after the cut', ({ encode }) => {
    const value = encode(HARMLESS);
    for (const start of [LIMIT - 25, LIMIT - 5]) {
      const row = home.queued(`cut-${start}.md`, fileWith(value, start, FLAG_LINE));
      expect(row.original_content).toContain('[truncated]');
      expect(recordOf(row.id)?.credential_found).toBe(1);
    }
  });

  it.each(ENCODINGS)('$name: the record says no for the same value before or after the cut', ({ encode }) => {
    const value = encode(HARMLESS);
    for (const start of [LIMIT - value.length - 1, LIMIT - value.length, LIMIT + 1]) {
      const row = home.queued(`whole-${start}.md`, fileWith(value, start, FLAG_LINE));
      expect(row.original_content).toContain('[truncated]');
      expect(recordOf(row.id)?.credential_found).toBe(0);
      expect(gate(row)).not.toBeNull();
    }
  });

  it.each(ENCODINGS)('$name: a value that ends exactly at the cut is read, and the record says yes for a credential', ({ encode }) => {
    const value = encode(ACCESS_ID);
    const row = home.queued('whole.md', fileWith(value, LIMIT - value.length, `${FLAG_LINE}first ${encode(HARMLESS)}\n`));
    expect(row.original_content).toContain(`${value}\n[truncated]`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  it.each([
    ['base64 after a word', `item/${base64(`? ${ACCESS_ID}`)}`],
    ['URL-safe base64', base64(`\u00FB\u00EF\u00BE ${ACCESS_ID}`).replace(/\+/g, '-').replace(/\//g, '_')],
    ['hex after a letter', `a${hex(ACCESS_ID)}`],
    ['hex bytes with a prefix', hex(ACCESS_ID).replace(/../g, '0x$& ')],
    ['one escape in a word', `https://example.org/?id=${ACCESS_ID.slice(0, 9)}${percent(ACCESS_ID[9])}${ACCESS_ID.slice(10)}`],
    ['hex inside base64', base64(hex(ACCESS_ID))],
    ['percent inside hex inside base64', base64(hex(percent(ACCESS_ID)))],
  ])('the record says yes for %s', (_what, value) => {
    const row = queuedWith(`first ${base64(HARMLESS)} ${hex(HARMLESS)} ${percent(HARMLESS)}\nsecond ${value}`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  /** A file whose kept part ends with `last`, and goes on with `next`. */
  const cutBetween = (last: string, next: string) =>
    `${`${FLAG_LINE}${LINE.repeat(200)}`.slice(0, LIMIT - last.length - 1)}\n${last}${next}\n${LINE.repeat(5)}`;

  it.each([
    ['a line end', 'bytes 0x62 0x6f 0x78\n', LINE],
    ['a space', 'bytes 0x62 0x6f 0x78 ', LINE],
    ['a comma and a line end', 'bytes 0x62, 0x6f, 0x78,\n', LINE],
    ['a comma, with the line end after the cut', 'bytes 0x62, 0x6f, 0x78,', `\n${LINE}`],
    ['the last byte, with a space after the cut', 'bytes 0x62 0x6f', ` ${LINE}`],
    ['inline code and a full stop', 'Example byte: `0x62`.', `\n${LINE}`],
    ['inline code, with the full stop after the cut', 'Example byte: `0x62`', `.\n${LINE}`],
    ['a link and a full stop', 'See [spare shelf](https://example.org/spare%20shelf).', `\n${LINE}`],
    ['a link, with the full stop after the cut', 'See [spare shelf](https://example.org/spare%20shelf)', `.\n${LINE}`],
  ])('a run that has ended is complete, and the record says no; the kept text ends with %s', (_what, last, next) => {
    const row = home.queued('bytes.md', cutBetween(last, next));
    expect(row.original_content).toContain(`${last}\n[truncated]`);
    expect(recordOf(row.id)?.credential_found).toBe(0);
    expect(gate(row)).not.toBeNull();
  });

  it('complete 0x bytes with a marker later in the next line: the record says no', () => {
    const row = home.queued('bytes.md', cutBetween('bytes 0x62 0x6f 0x78\n', `shelf ${IDENTIFIER}`));
    expect(recordOf(row.id)?.credential_found).toBe(0);
  });

  it('the last word is complete when no visible text follows the cut', () => {
    const text = cutBetween('Example byte: `0x62`', '').slice(0, LIMIT);
    const row = home.queued('end.md', `${text}${'\u200B'.repeat(10)}`);
    expect(row.original_content).toContain('`0x62`\n[truncated]');
    expect(recordOf(row.id)?.credential_found).toBe(0);
  });

  it.each([
    ['a letter follows closing punctuation', 'See [spare shelf](https://example.org/spare%20shelf', ').next'],
    ['a link is cut in its middle', 'See [spare shelf](https://example.org/spare%20', 'shelf).'],
    ['the cut is inside an escape', 'See [spare shelf](https://example.org/spare%2', '0shelf).'],
    ['a marker follows an escape', 'See https://example.org/spare%20', IDENTIFIER],
  ])('a word with an escape goes on after the cut: the record says yes when %s', (_what, last, next) => {
    const row = home.queued('word.md', cutBetween(last, next));
    expect(row.original_content).toContain(`${last}\n[truncated]`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  const harmlessRuns = ENCODINGS.slice(0, 2).map(({ name, encode }) => ({ name, run: encode(HARMLESS).replace(/=+$/, '') }));

  it.each(harmlessRuns.flatMap(({ name, run }) => ['[^1]', '[text](https://example.org)', '<br>', '"x'].map((next) => ({ name, run, next }))))(
    '$name: a run that ends at the cut is complete when $next follows, and the record says no', ({ run, next }) => {
      const row = home.queued('run.md', cutBetween(`text ${run}`, next));
      expect(row.original_content).toContain(`${run}\n[truncated]`);
      expect(recordOf(row.id)?.credential_found).toBe(0);
      expect(gate(row)).not.toBeNull();
    });

  it.each(harmlessRuns.flatMap(({ name, run }) => ['a', '=', '[REDACTED:sample]', '[REDACTED-sample]', '\\n', '&#65;'].map((next) => ({ name, run, next }))))(
    '$name: the record says yes when $next follows a run at the cut', ({ run, next }) => {
      const row = home.queued('run.md', cutBetween(`text ${run}`, next));
      expect(row.original_content).toContain(`${run}\n[truncated]`);
      expect(recordOf(row.id)?.credential_found).toBe(1);
    });

  it('base64: the record says yes when one more character follows the padding', () => {
    const row = home.queued('run.md', cutBetween(`text ${base64(HARMLESS)}`, 'a'));
    expect(row.original_content).toContain(`${base64(HARMLESS)}\n[truncated]`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  it.each([
    ['a footnote reference', '[^1]'],
    ['a named footnote reference and a full stop', '[^shelf-note].'],
    ['a curly quote', '\u201D'],
    ['a curly single quote', '\u2019'],
    ['an angle quote', '\u00BB'],
    ['an ellipsis', '\u2026'],
    ['a closing tag', '</code>'],
  ])('a finished link is complete when it is followed by %s, and the record says no', (_what, next) => {
    const link = '[spare shelf](https://example.org/spare%20shelf)';
    const row = home.queued('link.md', cutBetween(`See ${link}`, `${next}\n${LINE}`));
    expect(row.original_content).toContain(`${link}\n[truncated]`);
    expect(recordOf(row.id)?.credential_found).toBe(0);
    expect(gate(row)).not.toBeNull();
  });

  const ESCAPED_NAME = ['PASS', '%57', 'ORD='].join('');
  it.each([[6, '!!'], [7, '!!'], [7, '!'], [4, '!!!!']])(
    'closing marks after the cut are read with the last word: the record says yes for a credential, case %#', (count, marks) => {
      const kept = `${ESCAPED_NAME}${['Tr', '0ub', 'dor'].join('').slice(0, count)}`;
      const row = home.queued('marks.md', cutBetween(kept, `${marks}\n${LINE}`));
      expect(row.original_content).toContain(`${kept}\n[truncated]`);
      expect(recordOf(row.id)?.credential_found).toBe(1);
      expect(gate(row)).toBeNull();
    });

  it.each([['spare%20shelf', '!!'], ['label%3Dboxbox', '!!'], ['label%3Dboxbox', '!'], ['label%3Dboxe', '!!!!']])(
    'closing marks after the cut are read with the last word: the record says no for harmless words, case %#', (kept, marks) => {
      const row = home.queued('marks.md', cutBetween(kept, `${marks}\n${LINE}`));
      expect(recordOf(row.id)?.credential_found).toBe(0);
    });

  const LONG_FOOTNOTE = `[^${'n'.repeat(40)}]`;
  it.each([
    ['91 footnotes and a letter', '[^1]'.repeat(91), 'next', 1],
    ['1,000 footnotes and a letter', '[^1]'.repeat(1000), 'next', 1],
    ['91 footnotes and a space', '[^1]'.repeat(91), ' next', 1],
    ['90 long footnotes and a letter', LONG_FOOTNOTE.repeat(90), 'next', 1],
    ['90 long footnotes and a space', LONG_FOOTNOTE.repeat(90), ' next', 0],
    ['90 footnotes and a space', '[^1]'.repeat(90), ' next', 0],
  ])('up to 90 closing marks are read after the cut, and more give yes: %s', (_what, marks, next, answer) => {
    const row = home.queued('marks.md', cutBetween('label%3Dbox', `${marks}${next}`));
    expect(row.original_content).toContain('label%3Dbox\n[truncated]');
    expect(recordOf(row.id)?.credential_found).toBe(answer);
  });

  it.each(['\u200B', '\u0001'].flatMap((char) => [4000, 5000].map((count) => ({ char, count }))))(
    'invisible characters after the cut are not counted, and the record says yes for the byte behind them, case %#', ({ char, count }) => {
      const row = home.queued('bytes.md', cutBetween('bytes 0x62 0x6f ', `${char.repeat(count)}0x78`));
      expect(row.original_content).toContain('0x6f \n[truncated]');
      expect(recordOf(row.id)?.credential_found).toBe(1);
    });

  it.each([
    ['the next byte follows', 'bytes 0x62 0x6f\n', '0x78'],
    ['the cut is among the separators', 'bytes 0x62, 0x6f,', '\n  0x78'],
    ['no separator is kept and a byte follows', 'bytes 0x62 0x6f', ' 0x78'],
    ['no separator is kept and a byte follows on the next line', 'bytes 0x62, 0x6f', ',\n  0x78'],
    ['no separator is kept and a marker follows', 'bytes 0x62 0x6f', `\n  ${IDENTIFIER}`],
    ['the cut is after the first character of a byte', 'bytes 0x62 0', 'x6f'],
    ['the cut is after the prefix of a byte', 'bytes 0x62 0x', '6f'],
    ['the cut is before the last character of a byte', 'bytes 0x62 0x6', 'f'],
    ['a marker follows', 'bytes 0x62 0x6f ', IDENTIFIER],
    ['a marker follows after more separators', 'bytes 0x62 0x6f,', `\n  ${IDENTIFIER}`],
  ])('0x bytes at the cut: the record says yes when %s', (_what, last, next) => {
    const row = home.queued('bytes.md', cutBetween(last, next));
    expect(row.original_content).toContain(`${last}\n[truncated]`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  it.each(ENCODINGS)('$name: two values with the same start are both read', ({ encode }) => {
    const start = Array.from({ length: 120 }, (_, i) => 'ox'[((i * i) >> 3) & 1]).join('');
    const harmless = encode(`${start} box box box`);
    expect(recordOf(queuedWith(`first ${harmless}\nsecond ${harmless}`).id)?.credential_found).toBe(0);
    expect(recordOf(queuedWith(`first ${harmless}\nsecond ${encode(`${start} ${ACCESS_ID}`)}`).id)?.credential_found).toBe(1);
  });

  it('the record says no for a list of file paths with two kinds of escape', () => {
    const paths = Array.from({ length: 60 }, (_, i) => `- docs/guides/shelves/boxes/part-${i}/how-to-count.md`).join('\n');
    const row = queuedWith(`see https://example.org/a%20b and 0x1f\n${paths}`);
    expect(row.original_content).not.toContain('[truncated]');
    expect(recordOf(row.id)?.credential_found).toBe(0);
    expect(gate(row)).not.toBeNull();
  });

  it('the record says yes when there is more to decode than the check allows', () => {
    const row = queuedWith(`note %${'25'.repeat(1500)}`);
    expect(recordOf(row.id)?.credential_found).toBe(1);
  });

  it('the record says no for an ordinary file with harmless encoded text', () => {
    const row = queuedWith([
      'image data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJ',
      `sha256 ${sha256('box')}`,
      `commit ${sha256('shelf').slice(0, 40)}`,
      'see https://example.org/search?q=spare%20shelf%2C%20twelve%20boxes&lang=en%2DGB',
      `unsigned ${base64('{"alg":"none"}').replace(/=/g, '')}.${base64('{"note":"box"}').replace(/=/g, '')}`,
      `file docs/guides/shelves/how-to-count-the-boxes.md, text ${base64(HARMLESS)}`,
      'bytes 0x62 0x6f 0x78 0x65 0x73',
    ].join('\n'));
    expect(recordOf(row.id)?.credential_found).toBe(0);
    expect(gate(row)).toMatchObject({ original_content: row.original_content });
  });

  it('the default gate holds the row, and a later scan of a harmless file releases it', () => {
    const text = (value: string) => `${FLAG_LINE}first ${hex(HARMLESS)}\nsecond ${hex(value)}\n`;
    const row = home.queued('note.md', text(ACCESS_ID));
    expect(row.status).toBe('pending');
    expect(recordOf(row.id)).toEqual({ credential_found: 1, content_digest: sha256(row.original_content) });
    expect(gate(row)).toBeNull();
    expect(gate(row, { contentMode: 'metadata' })).toBeNull();

    const later = home.queued('note.md', text(HARMLESS));
    expect(later.id).toBe(row.id);
    expect(gate(later)).not.toBeNull();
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

  it('goes when the same text is stored again, and a new scan makes it again', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    const nextAudit = home.scanned('note.md').files[0].auditId;
    expect(nextAudit).not.toBe(row.audit_id);
    expect(recordOf(row.id)?.credential_found).toBe(0);

    // The statement every version of the queue runs for a pending row.
    const { changes } = getDatabase().prepare(`
      UPDATE quarantine
         SET original_title = ?, original_content = ?, reason = ?, threat_indicators = ?,
             anomaly_score = ?, firewall_result = ?, audit_id = ?
       WHERE id = ? AND status = 'pending'
    `).run(row.original_title, row.original_content, row.reason, row.threat_indicators,
      row.anomaly_score, row.firewall_result, nextAudit, row.id);
    expect(changes).toBe(1);

    const stored = rowById(row.id);
    expect(stored).toEqual({ ...row, audit_id: nextAudit });
    expect(recordOf(row.id)).toBeUndefined();
    expect(gate(stored)).toBeNull();
    expect(gate(stored, { excludeSensitive: false })).toBeNull();

    expect(home.scan()).toMatchObject({ updated: 1, items: [{ quarantineId: row.id }] });
    expect(recordOf(row.id)).toEqual({ credential_found: 0, content_digest: sha256(row.original_content) });
    expect(gate(rowById(row.id))).not.toBeNull();
  });

  it('stays when the audit entry of its row is removed', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    const before = recordOf(row.id);
    expect(before).toBeDefined();
    expect(deleteAuditEntry(row).audit_id).toBeNull();
    expect(recordOf(row.id)).toEqual(before);
  });

  it('is not taken over by a new row with the same id and the same text', () => {
    const row = home.queued('note.md', `${FLAG_LINE}${LINE}`);
    const db = getDatabase();
    db.pragma('foreign_keys = OFF');
    db.prepare('DELETE FROM quarantine WHERE id = ?').run(row.id);
    expect(recordOf(row.id)).toBeDefined();
    const { changes, lastInsertRowid } = db.prepare(`
      INSERT INTO quarantine (id, original_title, original_content, source_type, source_identifier, reason, firewall_result)
      VALUES (?, ?, ?, 'memory_file', ?, ?, ?)
    `).run(row.id, row.original_title, row.original_content, row.source_identifier, row.reason, row.firewall_result);
    db.pragma('foreign_keys = ON');
    expect([changes, lastInsertRowid]).toEqual([1, row.id]);
    expect(recordOf(row.id)).toBeUndefined();
    expect(gate(rowById(row.id), { excludeSensitive: false })).toBeNull();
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

  it('is made for a file the scan flagged, and not for one whose risk was raised afterwards', () => {
    home.write('plain.md', LINE);
    const result = home.scanned('plain.md');
    expect(result.files).toHaveLength(1);
    expect(result.files[0]).toMatchObject({ firewallResult: 'ALLOW', risk: 'SAFE' });
    result.files[0].risk = 'MEDIUM';
    const id = queueMemoryFileScanFindings(result).items[0].quarantineId as number;
    expect(rowById(id).status).toBe('pending');
    expect(recordOf(id)).toBeUndefined();
    expect(gate(rowById(id))).toBeNull();
    expect(gate(rowById(id), { excludeSensitive: false })).toBeNull();

    const flagged = home.queued('flagged.md', `${FLAG_LINE}${LINE}`);
    expect(recordOf(flagged.id)).toEqual({ credential_found: 0, content_digest: sha256(flagged.original_content) });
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

  it.each([
    ['the checks could not run', LINE, 0],
    ['the check of the first part could not run', LINE.repeat(200), LIMIT],
  ])('says yes, and the text is withheld, when %s', (_what, text, onlyLength) => {
    home.write('note.md', `${FLAG_LINE}${text}`);
    const original = String.prototype.normalize;
    const normalize = jest.spyOn(String.prototype, 'normalize').mockImplementation(function (this: string, form?: string) {
      if (onlyLength && this.length !== onlyLength) return original.call(this, form);
      throw new Error('unavailable');
    });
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

/** A queued row whose record was made for other text. */
function withRecordForOtherText(row: Row): Row {
  getDatabase().prepare('UPDATE memory_file_row_checks SET content_digest = ? WHERE quarantine_id = ?').run(sha256('other'), row.id);
  return row;
}

describe('rows without a matching record are held until the file is scanned again', () => {
  const raw = fileWith(GOOGLE, POSITIONS.across(GOOGLE));
  const HELD: Array<[string, () => Row]> = [
    ['no record', () => asEarlierRow(home.queued('note.md', raw), raw)],
    ['a record for other text', () => withRecordForOtherText(home.queued('note.md', `${FLAG_LINE}${LINE}`))],
    ['text stored by an earlier version', () => rewrittenByEarlierVersion(home.queued('note.md', `${FLAG_LINE}${LINE}`), raw)],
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

  it.each(['agent', 'cli', 'web', 'unknown'])('a %s row needs no record: a marked one is sent, one without the marker is not', (sourceType) => {
    const db = getDatabase();
    const auditId = db.prepare(`
      INSERT INTO defence_audit (source_type, source_identifier, trust_score, sensitivity_level, firewall_result, operation, reason)
      VALUES (?, 'x', 0.4, 'PUBLIC', 'QUARANTINE', 'write', 'held')
    `).run(sourceType).lastInsertRowid;
    const id = Number(db.prepare(`
      INSERT INTO quarantine (original_content, original_title, source_type, source_identifier, reason, threat_indicators,
        anomaly_score, firewall_result, status, audit_id, reviewed_by)
      VALUES (?, 'note', ?, 'x', 'held', '[]', 0.5, 'QUARANTINE', 'pending', ?, 'shieldcortex:new-text')
    `).run(`note ${GITHUB}`, sourceType, auditId).lastInsertRowid);

    expect(gate(rowById(id), { excludeSensitive: false }))
      .toMatchObject({ original_content: 'note [REDACTED-api_key-github]', source_type: sourceType });
    rejectQuarantineItem(id);
    expect(gate(rowById(id), { excludeSensitive: false })).toBeNull();
    db.prepare("UPDATE quarantine SET status = 'pending', reviewed_by = NULL WHERE id = ?").run(id);
    expect(gate(rowById(id), { excludeSensitive: false })).toBeNull();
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

  it.each(['earlier', 'current'])('an edit past the text the new form shows brings a file reviewed in the %s form back; the unchanged file stays reviewed', (form) => {
    const [before, after] = ['oldname@example.org', 'name@example.org'];
    const lead = `${FLAG_LINE}SSN ${IDENTIFIER}\nmail ${before}\n`;
    const end = '\nInventory day: ';
    const start = `${`${lead}${LINE.repeat(200)}`.slice(0, LIMIT - end.length)}${end}`;
    const original = `${start}Mon\n${LINE}`;
    const edited = `${start.replace(before, after)}Wed\n${LINE}`;
    let row = home.queued('note.md', original);
    if (form === 'earlier') row = asEarlierRow(row, original);
    rejectQuarantineItem(row.id);
    expect(home.scan()).toMatchObject({ created: 0, updated: 0, skippedReviewed: 1 });

    // The earlier form shows the changed word; the new form is the reviewed text.
    home.write('note.md', edited);
    expect(original.indexOf('Mon')).toBe(LIMIT);
    expect(earlierForm(row, edited)).toContain('Inventory day: Wed');
    expect(earlierForm(row, original)).toBe(row.original_content);
    expect(row.original_content.endsWith(`Content excerpt:\n${home.scanned('note.md').files[0].contentExcerpt}`)).toBe(true);

    expect(home.scan()).toMatchObject({ created: 1, updated: 0, skippedReviewed: 0 });
    const again = rowFor(String(row.source_identifier));
    expect(again).toMatchObject({ status: 'pending', original_content: row.original_content });
    expect(again.id).not.toBe(row.id);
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
    ['a record for other text', () => withRecordForOtherText(home.queued('note.md', `${FLAG_LINE}${LINE}`))],
    ['text stored by an earlier version', () => rewrittenByEarlierVersion(home.queued('note.md', `${FLAG_LINE}${LINE}`), raw)],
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
