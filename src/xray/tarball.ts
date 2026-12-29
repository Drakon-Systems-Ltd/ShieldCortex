/**
 * Package tarball reader
 *
 * Writes the files of a tar archive to a folder so they can be scanned, under
 * the names a package manager gives them, and lists every entry it could not
 * read in full.
 */

import fs from 'fs';
import path from 'path';

import type { XRaySkipReason } from './types.js';
import { isManifestFile } from './skill-root.js';

/** Max number of entries we will extract from a single tarball. */
export const MAX_TARBALL_ENTRIES = 10_000;
/** Longest record block that is read; npm ignores longer ones too. */
const MAX_RECORD_BYTES = 1024 * 1024;
const BLOCK = 512;

/** A tarball entry that was not extracted, or not in full. */
export interface LeftOutEntry {
  name: string;
  reason: XRaySkipReason;
}

/** Records describe the entry after them (`g`: every entry after them) and are no file themselves. */
const RECORD_TYPES = 'xXgLNK';
/** Entry types that records apply to. */
const DESCRIBED_TYPES = '01234567D';

/** Number fields that make npm refuse a header when they are out of range: pax key, offset, length. */
const NUMBERS: Array<[string, number, number]> = [
  ['mode', 100, 8], ['uid', 108, 8], ['gid', 116, 8], ['size', 124, 12], ['mtime', 136, 12],
];
/** The same, for fields that only exist with the ustar mark; the times only when byte 475 is zero. */
const USTAR_NUMBERS: typeof NUMBERS = [['', 329, 8], ['', 337, 8]];
const USTAR_TIMES: typeof NUMBERS = [['atime', 476, 12], ['ctime', 488, 12]];

/** Cut exactly as npm cuts it: from the first zero byte to the end of that line. */
const cut = (value: string): string => value.replace(/\0.*/, '');
const text = (buf: Buffer): string => cut(buf.toString('utf-8'));

/** A number field: octal text, or binary when the first bit is set. Null when it is out of range. */
function readNumber(field: Buffer): number | null {
  if (!(field[0] & 0x80)) return Math.max(0, parseInt(text(field).trim(), 8) || 0);
  const value = Number(field[0] === 0x80
    ? BigInt(`0x${field.toString('hex', 1)}`)
    : BigInt.asIntN(field.length * 8, BigInt(`0x${field.toString('hex')}`)));
  return Number.isSafeInteger(value) ? Math.max(0, value) : null;
}

/** The checksum adds up every byte of the header, its own field read as spaces. */
function hasValidChecksum(header: Buffer): boolean {
  let sum = 8 * 0x20;
  for (let i = 0; i < BLOCK; i++) if (i < 148 || i >= 156) sum += header[i];
  return sum === readNumber(header.subarray(148, 160));
}

/**
 * Pax records as the format defines them: `<length> <key>=<value>\n`, where the
 * length covers the whole record. Null when a byte belongs to no such record.
 */
function readPaxRecords(data: Buffer): Map<string, string> | null {
  const found = new Map<string, string>();
  for (let at = 0; at < data.length;) {
    const space = data.indexOf(0x20, at);
    const digits = space < 0 ? '' : data.toString('latin1', at, Math.min(space, at + 9));
    const end = at + Number(digits);
    const equals = data.indexOf(0x3d, space);
    if (!/^\d+$/.test(digits) || end > data.length || equals < 0 || equals >= end || data[end - 1] !== 0x0a) return null;
    found.set(data.toString('utf-8', space + 1, equals), data.toString('utf-8', equals + 1, end - 1));
    at = end;
  }
  return found;
}

/** Pax records as npm reads them: line by line, passing over a line that is no record. */
function readPaxLines(data: Buffer): Map<string, string> {
  const found = new Map<string, string>();
  for (const line of data.toString('utf-8').replace(/\n$/, '').split('\n')) {
    const length = parseInt(line, 10);
    if (length !== Buffer.byteLength(line) + 1) continue;
    const [key, ...rest] = line.slice(`${length} `.length).split('=');
    const value = cut(rest.join('='));
    if (key !== 'size' || Number(value) >= 0) found.set(key, value);
  }
  return found;
}

/** What a record entry says about the entries it describes. `unclear`: that may be wrong. */
function readRecord(type: string, data: Buffer, size: number): { found: Map<string, string>; unclear: boolean } {
  const found = new Map<string, string>();
  if (data.length < size || size > MAX_RECORD_BYTES) return { found, unclear: true };
  if (type === 'K' || size === 0) return { found, unclear: false };
  if (type === 'L' || type === 'N') return { found: found.set('path', text(data)), unclear: false };
  const lines = readPaxLines(data);
  const records = readPaxRecords(data);
  return { found: lines, unclear: !records || ['path', 'size'].some((key) => records.get(key) !== lines.get(key)) };
}

interface Header {
  type: string;
  name: string;
  /** Bytes of content after the header. */
  size: number;
  isFolder: boolean;
}

/** Read a header with the records that apply to it. Null when npm does not take the block for a header. */
function readHeader(header: Buffer, records: Map<string, string>, allRecords: Map<string, string>): Header | null {
  const type = text(header.subarray(156, 157)) || '0';
  const described = DESCRIBED_TYPES.includes(type);
  const given = (key: string): string | undefined => (described ? records.get(key) ?? allRecords.get(key) : undefined);
  // A path for the whole archive does not count.
  const recordedName = described ? records.get('path') : undefined;
  const ownName = recordedName ?? text(header.subarray(0, 100));

  // Without the ustar mark the prefix field holds something else. With byte 475 zero its last bytes hold times.
  const hasMark = header.toString('latin1', 257, 265) === 'ustar\x0000';
  const hasTimes = header[475] === 0;
  const prefix = hasMark ? text(header.subarray(345, hasTimes ? 475 : 500)) : '';
  const fullName = hasMark && (prefix || !hasTimes) ? `${prefix}/${ownName}` : ownName;

  const link = text(header.subarray(157, 257));
  const linkFits = type === '1' || type === '2' ? link !== '' : link === '' || type === 'x' || type === 'g';
  const numbers = [...NUMBERS, ...(hasMark ? USTAR_NUMBERS : []), ...(hasMark && hasTimes ? USTAR_TIMES : [])];
  const inRange = numbers.every(([key, at, length]) => given(key) !== undefined || readNumber(header.subarray(at, at + length)) !== null);
  if (!hasValidChecksum(header) || !fullName || !linkFits || !inRange) return null;

  // A folder has no content, whatever its size field says.
  const isFolder = type === '5' || (type === '0' && ownName.endsWith('/'));
  const size = isFolder ? 0 : Number(given('size') ?? readNumber(header.subarray(124, 136)));
  return { type, name: recordedName ?? fullName, size, isFolder };
}

/** Everything in front of the first folder or file name: `/`, `c:/`, `//server/share/`. npm removes it. */
const ROOTS = /^(?:\/(?!\/\?\/)|[\\/]{2}[^\\/]+[\\/]+[^\\/]+(?:[\\/]|$)|[\\/]|[a-z]:[\\/]?)+/i;

/** Names a top folder keeps in the report. */
const PLAIN_FOLDER = /^(?!node_modules$)[\w@][\w.@-]{0,99}$/;

/** `file`, or the same name in a new folder when an earlier entry already took it. */
function freePath(file: string): string {
  if (!fs.existsSync(file)) return file;
  return path.join(fs.mkdtempSync(path.join(path.dirname(file), 'duplicate-')), path.basename(file));
}

/** Create a folder. A file from an earlier entry that is in the way moves aside and is kept. */
function makeFolder(dir: string): void {
  try {
    fs.mkdirSync(dir, { recursive: true });
  } catch (err) {
    if (!['EEXIST', 'ENOTDIR'].includes((err as NodeJS.ErrnoException).code ?? '')) throw err;
    let blocking = dir;
    while (!fs.existsSync(blocking)) blocking = path.dirname(blocking);
    if (fs.statSync(blocking).isDirectory()) throw err;
    fs.renameSync(blocking, freePath(blocking));
    fs.mkdirSync(dir, { recursive: true });
  }
}

/** Write the file. False when that is not possible, for example a name that is too long. */
function write(file: string, data: Buffer): boolean {
  try {
    makeFolder(path.dirname(file));
    fs.writeFileSync(freePath(file), data);
    return true;
  } catch {
    return false;
  }
}

/**
 * Extract the files of a tar archive into `outDir`, each in the place npm gives
 * it. npm drops the first folder of every name, so all entries share one folder
 * here, named after the first. Reads the ustar format with pax and GNU
 * long-name records. Returns what it did not extract in full.
 */
export function extractTarBuffer(buf: Buffer, outDir: string): LeftOutEntry[] {
  const leftOut: LeftOutEntry[] = [];
  const root = path.resolve(outDir);
  /** Holds everything npm installs. */
  let packageDir: string | undefined;
  let entries = 0;
  let offset = 0;
  /** From the records since the last entry, and from those for the whole archive. */
  let records = new Map<string, string>();
  const allRecords = new Map<string, string>();
  let unclear = false;
  /** A record for the whole archive names or sizes entries, or cannot be read. */
  let allUnclear = false;
  let last: 'entry' | 'empty' | 'invalid' = 'entry';
  /** A record is waiting for the entry it describes. */
  let unfinished = false;
  /** The end mark was read. npm reads nothing after it. */
  let ended = false;

  while (offset + BLOCK <= buf.length) {
    const block = buf.subarray(offset, offset + BLOCK);
    offset += BLOCK;

    // Two empty blocks end the archive; npm reads on after a single one.
    if (block.every((b) => b === 0)) {
      if (last === 'empty') {
        ended = true;
        break;
      }
      last = 'empty';
      continue;
    }

    // The size cap alone does not limit how many small entries an archive holds.
    if (++entries > MAX_TARBALL_ENTRIES) {
      throw new Error(`Tarball exceeds ${MAX_TARBALL_ENTRIES} entry cap`);
    }

    const header = readHeader(block, records, allRecords);
    // Like npm: this block is no header, so the next one may be. Blocks in a row count once.
    if (!header) {
      if (last !== 'invalid') leftOut.push({ name: text(block.subarray(0, 100)), reason: 'unreadable' });
      last = 'invalid';
      continue;
    }
    last = 'entry';
    const { type, name, size, isFolder } = header;
    const data = buf.subarray(offset, offset + size);
    offset += Math.ceil(size / BLOCK) * BLOCK;

    unfinished = RECORD_TYPES.includes(type);
    if (unfinished) {
      const record = readRecord(type, data, size);
      if (type === 'g') allUnclear ||= record.unclear || record.found.has('path') || record.found.has('size');
      else unclear ||= record.unclear;
      for (const [key, value] of record.found) (type === 'g' ? allRecords : records).set(key, value);
      continue;
    }

    let reason: XRaySkipReason | undefined = allUnclear || unclear || data.length < size ? 'unreadable' : undefined;
    records = new Map();
    unclear = false;

    const [top, ...rest] = (path.sep === '\\' ? name.replaceAll('\\', '/') : name).split('/');
    // npm does not install a name with only one part. It is scanned beside the package.
    let folder = root;
    let place = top;
    if (rest.length > 0) {
      packageDir ??= path.join(root, PLAIN_FOLDER.test(top) ? top : 'package');
      folder = packageDir;
      place = rest.join('/').replace(ROOTS, '');
    }

    // Path traversal protection: verify the target stays within its folder
    const file = path.resolve(folder, place);
    const isInside = file.startsWith(folder + path.sep) || (isFolder && file === folder);
    if (!isInside || (rest.length > 0 && place.split(/[\\/]/).includes('..'))) {
      reason = 'excluded-path';
    } else if (type === '1' || type === '2') { // Hard link or symlink
      reason = 'symlink-outside';
    } else if (isFolder) {
      if (fs.existsSync(file)) makeFolder(file);
    } else if (type === '0' || type === '7') { // Regular file
      // An empty file has nothing to scan, but it can make the package a skill.
      if ((size > 0 || isManifestFile(file)) && !write(file, data)) reason = 'unreadable';
    } else {
      reason = 'unreadable';
    }
    if (reason) leftOut.push({ name, reason });
  }

  if (unfinished || (!ended && buf.subarray(offset).some((b) => b !== 0))) {
    leftOut.push({ name: 'end of archive', reason: 'unreadable' });
  }
  return leftOut;
}
