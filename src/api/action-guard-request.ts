/**
 * Reads the body of `POST /api/v1/action-guard`.
 *
 * A body is parsed like every other JSON body, or it is read in pieces: then
 * only the tool name and the selected fields are held, and the call gets the
 * late answer. No text of a body is logged or written to disk.
 */
import type { IncomingMessage } from 'http';
import type { NextFunction, Request, Response } from 'express';
import { SELECTED_FIELDS, SELECTED_FIELDS_LIMIT } from './action-guard-refusals.js';
import { requestStart } from './request-clock.js';

export const PARSED_LIMIT_BYTES = 1_048_576;
/** The connection is closed at these limits. The time counts from the start of the request. */
export const READ_LIMIT_BYTES = 64 * 1_048_576;
export const READ_LIMIT_MS = 5_000;

/** A code point in JSON: at most two `\uXXXX` escapes. */
const BYTES_PER_POINT = 12;
/** What is held of the selected fields. */
const KEPT_LIMIT_BYTES = (SELECTED_FIELDS_LIMIT + 1) * BYTES_PER_POINT;
/** The same for the entries of lists: joining puts a space between them. */
const ENTRIES_LIMIT = SELECTED_FIELDS_LIMIT + 1 + SELECTED_FIELDS.length;
const KEY_LIMIT_BYTES = 256;
const TOOL_LIMIT_BYTES = 4_096;

const QUOTE = 0x22;
const COMMA = 0x2c;
const BACKSLASH = 0x5c;
const OPEN_LIST = 0x5b;
const CLOSE_LIST = 0x5d;
const OPEN_OBJECT = 0x7b;
const CLOSE_OBJECT = 0x7d;

export interface CallFields {
  tool: string;
  /** The selected fields only. */
  args: Record<string, string | string[]>;
  /** `args` does not hold all of the selected fields. */
  incomplete: boolean;
}

/** Takes the tool name and the selected fields out of a JSON body that arrives in pieces. */
export class CallFieldReader {
  private readonly fields: CallFields = { tool: '', args: {}, incomplete: false };
  private depth = 0;
  /** Which of the outer three levels is an object; deeper ones do not matter. */
  private readonly isObject = [false, false, false];
  private readonly key: Array<string | null> = [null, null];
  private keyComes = false;
  private inText = false;
  private escaped = false;
  private isKey = false;
  /** The pieces of the text that is being read, or null when it is not needed. */
  private pieces: Buffer[] | null = null;
  private pieceBytes = 0;
  private keptBytes = 0;
  private entries = 0;

  push(chunk: Buffer): void {
    const end = chunk.length;
    let i = 0;
    while (i < end) {
      if (this.inText) {
        const from = i;
        for (; i < end; i++) {
          if (this.escaped) this.escaped = false;
          else if (chunk[i] === BACKSLASH) this.escaped = true;
          else if (chunk[i] === QUOTE) break;
        }
        this.keep(chunk, from, i);
        if (i < end) {
          i++;
          this.inText = false;
          this.endText();
        }
        continue;
      }
      switch (chunk[i++]) {
        case QUOTE: this.startText(); break;
        case OPEN_OBJECT: this.open(true); break;
        case OPEN_LIST: this.open(false); break;
        case CLOSE_OBJECT:
        case CLOSE_LIST:
          this.depth = Math.max(0, this.depth - 1);
          this.keyComes = false;
          break;
        case COMMA:
          this.keyComes = this.depth >= 1 && this.depth <= 2 && this.isObject[this.depth - 1]!;
          break;
      }
    }
  }

  end(): CallFields {
    return this.fields;
  }

  private open(isObject: boolean): void {
    if (this.depth < 3) this.isObject[this.depth] = isObject;
    this.depth++;
    if (this.depth <= 2) this.key[this.depth - 1] = null;
    this.keyComes = isObject && this.depth <= 2;
    if (this.depth === 3 && !isObject && this.inSelectedField()) this.fields.args[this.key[1]!] = [];
  }

  /** Inside `args`, at the value of a selected field. */
  private inSelectedField(): boolean {
    return this.isObject[0]! && this.isObject[1]! && this.key[0] === 'args'
      && this.key[1] !== null && SELECTED_FIELDS.includes(this.key[1]!);
  }

  private isNeeded(): boolean {
    if (this.isKey) return true;
    if (this.depth === 1) return this.isObject[0]! && this.key[0] === 'tool';
    if (this.fields.incomplete || !this.inSelectedField()) return false;
    return this.depth === 2 || (this.depth === 3 && !this.isObject[2]);
  }

  private startText(): void {
    this.inText = true;
    this.isKey = this.keyComes;
    this.keyComes = false;
    this.pieces = this.isNeeded() ? [] : null;
    this.pieceBytes = 0;
  }

  private keep(chunk: Buffer, from: number, to: number): void {
    if (this.pieces === null || from === to) return;
    this.pieceBytes += to - from;
    if (this.isKey) {
      // Not a name that matters.
      if (this.pieceBytes > KEY_LIMIT_BYTES) this.pieces = null;
    } else if (this.depth === 1) {
      if (this.pieceBytes > TOOL_LIMIT_BYTES) this.pieces = null;
    } else {
      this.keptBytes += to - from;
      if (this.keptBytes > KEPT_LIMIT_BYTES) {
        this.fields.incomplete = true;
        this.pieces = null;
      }
    }
    // A copy: a part of the chunk would keep the whole chunk in memory.
    this.pieces?.push(Buffer.from(chunk.subarray(from, to)));
  }

  private endText(): void {
    let text: string | null = null;
    if (this.pieces !== null) {
      try {
        text = JSON.parse(`"${Buffer.concat(this.pieces).toString('utf8')}"`) as string;
      } catch {
        if (!this.isKey && this.depth > 1) this.fields.incomplete = true;
      }
      this.pieces = null;
    }
    if (this.isKey) this.startValue(text);
    else if (text === null) return;
    else if (this.depth === 1) this.fields.tool = text;
    else if (this.depth === 2) this.fields.args[this.key[1]!] = text;
    else {
      (this.fields.args[this.key[1]!] as string[]).push(text);
      if (++this.entries > ENTRIES_LIMIT) this.fields.incomplete = true;
    }
  }

  /** The last value of a name counts, as it does for JSON.parse. Only `incomplete` stays once it is set. */
  private startValue(name: string | null): void {
    this.key[this.depth - 1] = name;
    if (this.depth === 1) {
      if (name === 'tool') this.fields.tool = '';
      if (name === 'args') this.fields.args = {};
    } else if (this.inSelectedField()) {
      delete this.fields.args[name!];
    }
  }
}

export interface ReadRequest {
  bytes: number;
  /** Set when the body was read in pieces: all that is known of the call. */
  fields?: CallFields;
}

const readRequests = new WeakMap<IncomingMessage, ReadRequest>();

/** What this parser read of a request; undefined when another parser read it. */
export function readRequest(req: IncomingMessage): ReadRequest | undefined {
  return readRequests.get(req);
}

/** The forms of the type that this parser takes: no parameter but the usual charset. */
const PLAIN_JSON = /^[ \t]*application\/json[ \t]*(?:;[ \t]*charset[ \t]*=[ \t]*(?:utf-8|"utf-8")[ \t]*)?$/i;

/** The bodies this parser takes. Everything else is left to the general JSON parser. */
function isPlainJson(req: Request): boolean {
  if (!req.is('application/json')) return false;
  const encoding = req.headers['content-encoding'];
  if (encoding !== undefined && encoding.toLowerCase() !== 'identity') return false;
  return PLAIN_JSON.test(req.headers['content-type'] ?? '');
}

/** Same rules as the general JSON parser: an empty body is `{}`, and only an object or a list is accepted. */
function parseBody(body: Buffer): unknown {
  if (body.length === 0) return {};
  const text = new TextDecoder('utf-8').decode(body);
  if (/^[ \t\n\r]*[{[]/.test(text)) {
    try {
      return JSON.parse(text);
    } catch {
      // Its message quotes the body, so it is not passed on.
    }
  }
  throw Object.assign(new Error('The body is not valid JSON'), { status: 400 });
}

/** Middleware: reads the body and hands the request on, or closes the connection at a limit. */
export function readActionGuardRequest(req: Request, res: Response, next: NextFunction): void {
  if (!isPlainJson(req)) {
    next();
    return;
  }
  let held: Buffer[] = [];
  let bytes = 0;
  let reader: CallFieldReader | null = null;

  const finish = (): void => {
    clearTimeout(timer);
    req.off('data', onData);
    req.off('end', onEnd);
    res.off('close', finish);
    held = [];
    reader = null;
  };
  const closeConnection = (): void => {
    finish();
    req.socket.destroy();
  };
  const onData = (chunk: Buffer): void => {
    bytes += chunk.length;
    if (bytes > READ_LIMIT_BYTES) {
      closeConnection();
      return;
    }
    if (reader === null) {
      held.push(chunk);
      if (bytes <= PARSED_LIMIT_BYTES) return;
      reader = new CallFieldReader();
      for (const part of held) reader.push(part);
      held = [];
    } else {
      reader.push(chunk);
    }
  };
  const onEnd = (): void => {
    const body = held;
    const fields = reader?.end();
    finish();
    try {
      req.body = fields ? {} : parseBody(Buffer.concat(body));
    } catch (error) {
      next(error);
      return;
    }
    readRequests.set(req, { bytes, fields });
    next();
  };
  const timer = setTimeout(closeConnection, Math.max(0, requestStart(req) + READ_LIMIT_MS - performance.now()));
  req.on('data', onData);
  req.on('end', onEnd);
  // The client is gone.
  res.on('close', finish);
}
