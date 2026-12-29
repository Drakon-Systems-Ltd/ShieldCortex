/**
 * Shared set-up for the OpenClaw save suites: the real hook and the built plugin
 * in child processes, the real built server over stdio, a real database in a
 * throwaway home. Only the program `npx` is replaced (openclaw-save-npx.mjs).
 */
import Database from 'better-sqlite3';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

export const ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const SUPPORT = path.join(ROOT, 'src', '__tests__', 'support');
const HOOK_DIR = path.join(ROOT, 'hooks', 'openclaw', 'cortex-memory');
const SERVER = path.join(ROOT, 'dist', 'index.js');
const PLUGIN = path.join(ROOT, 'plugins', 'openclaw', 'dist', 'index.js');
for (const built of [SERVER, PLUGIN]) {
  if (!fs.existsSync(built)) throw new Error('run npm run build:ts first');
}

export const HELD_ANSWER = 'Held for review, not stored.';
export const LIST_FILE = 'openclaw-saved-memories.json';
export const OLD_LIST_FILE = 'openclaw-memory-cache.json';
/** Put a custom pattern in place, so that a text with this word is held. */
export const HOLD_WORD = 'quayside-lantern';
export const HOLD_PATTERN_NAME = 'test hold';
export const holdPattern: Step = {
  sql: `INSERT INTO custom_patterns (name, category, severity, regex, description)
        VALUES ('${HOLD_PATTERN_NAME}', 'custom', 'medium', '${HOLD_WORD}', '')`,
};

export interface StubSettings {
  exit?: 0 | 1;
  override?: Record<string, unknown>;
  behave?: 'hang' | 'die' | 'print';
  text?: string;
  requestsDone?: boolean;
  serverImport?: string;
}

export type Step =
  | { init: true }
  | { stub: StubSettings }
  | { mode: 'active' | 'paused' | 'kill_switch' }
  | { sql: string }
  | { load: 'hook' | 'plugin' }
  | { pluginConfig: Record<string, unknown> }
  | { event: Record<string, unknown> }
  | { capture: string[] };

export interface RunResult {
  /** The user lines of each event, in order. */
  messages: string[][];
  /** Everything the process printed. */
  output: string;
}

type Row = Record<string, unknown>;

/** The four places that save, each fed with one text that yields one memory. */
export type Caller = 'session end' | 'session stop' | 'keyword' | 'plugin';
export const CALLERS: Caller[] = ['session end', 'session stop', 'keyword', 'plugin'];

export const CALLER_TAGS: Record<Caller, string[]> = {
  'session end': ['auto-extracted', 'openclaw-hook'],
  'session stop': ['auto-extracted', 'openclaw-hook', 'session-stop'],
  keyword: ['keyword-trigger', 'openclaw-hook', 'trigger:remember-this'],
  plugin: ['auto-extracted', 'realtime-plugin', 'llm-output'],
};

/**
 * The text a caller is fed. "We decided" is a trigger phrase of its own, and the
 * keyword path uses the first one it knows, so there the sentence starts otherwise.
 */
export function textFor(caller: Caller, text: string): string {
  return caller === 'keyword' ? text.replace(/^We decided to /, 'Everyone agreed to ') : text;
}

/** The content a caller stores for that text: a session keeps the decision without its opening words. */
export function storedText(caller: Caller, text: string): string {
  return caller === 'session end' || caller === 'session stop' ? text.replace(/^We decided to /, '') : textFor(caller, text);
}

export class SaveHome {
  readonly dir: string;
  private sessions = 0;

  constructor(config: Record<string, unknown> = {}) {
    this.dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-openclaw-save-'));
    for (const dir of ['bin', 'hook', '.shieldcortex']) fs.mkdirSync(this.file(dir));
    fs.writeFileSync(this.file('.shieldcortex', 'config.json'), JSON.stringify({
      binaryPath: SERVER, openclawAutoMemory: true, ...config,
    }));
    fs.writeFileSync(this.file('stub.json'), JSON.stringify({ exit: 0 }));
    fs.writeFileSync(
      this.file('bin', 'npx'),
      `#!/bin/sh\nexec "${process.execPath}" "${path.join(SUPPORT, 'openclaw-save-npx.mjs')}" "$@"\n`,
      { mode: 0o755 },
    );
    // The layout of an installed hook: handler and runtime side by side.
    fs.writeFileSync(this.file('hook', 'handler.mjs'), ts.transpileModule(
      fs.readFileSync(path.join(HOOK_DIR, 'handler.ts'), 'utf8'),
      { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
    ).outputText);
    fs.copyFileSync(path.join(HOOK_DIR, 'runtime.mjs'), this.file('hook', 'runtime.mjs'));
  }

  file(...parts: string[]): string {
    return path.join(this.dir, ...parts);
  }

  remove(): void {
    fs.rmSync(this.dir, { recursive: true, force: true });
  }

  /** The step that makes one caller save `text`. */
  step(caller: Caller, text: string): Step {
    if (caller === 'plugin') return { capture: [text] };
    if (caller === 'keyword') {
      return { event: { type: 'message', role: 'user', content: `remember this: ${textFor(caller, text)}` } };
    }
    return this.session(caller, [text]);
  }

  /** End or stop a session whose assistant said these texts. */
  session(caller: 'session end' | 'session stop', texts: string[]): Step {
    const transcript = this.file(`session-${++this.sessions}.jsonl`);
    fs.writeFileSync(transcript, texts.map((text) => JSON.stringify({
      type: 'message', message: { role: 'assistant', content: [{ type: 'text', text }] },
    })).join('\n'));
    const entry = { sessionFile: transcript };
    return caller === 'session end'
      ? { event: { type: 'command', action: 'new', context: { previousSessionEntry: entry } } }
      : { event: { type: 'command', action: 'stop', context: { sessionEntry: entry } } };
  }

  async run(steps: Step[], options: { env?: Record<string, string>; noNpx?: boolean } = {}): Promise<RunResult> {
    fs.writeFileSync(this.file('steps.json'), JSON.stringify(steps));
    fs.rmSync(this.file('out.json'), { force: true });
    const output = await this.node([path.join(SUPPORT, 'openclaw-save-drive.mjs')], options);
    return { messages: JSON.parse(fs.readFileSync(this.file('out.json'), 'utf8')), output };
  }

  /** Run node in the test home, and return what it printed. */
  node(args: string[], options: { env?: Record<string, string>; noNpx?: boolean } = {}): Promise<string> {
    const bin = options.noNpx ? this.file('hook') : `${this.file('bin')}${path.delimiter}${process.env.PATH ?? ''}`;
    return new Promise((resolve, reject) => {
      const child = spawn(process.execPath, args, {
        cwd: this.dir,
        env: {
          PATH: bin,
          HOME: this.dir,
          USERPROFILE: this.dir,
          TMPDIR: os.tmpdir(),
          SC_SAVE_TEST_ROOT: ROOT,
          SHIELDCORTEX_CONFIG_DIR: this.file('.shieldcortex'),
          SHIELDCORTEX_SKIP_SELF_HEAL: '1',
          SHIELDCORTEX_SKIP_EMBEDDINGS: '1',
          ...options.env,
        },
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      let output = '';
      child.stdout.on('data', (chunk) => { output += chunk; });
      child.stderr.on('data', (chunk) => { output += chunk; });
      child.on('error', reject);
      child.on('close', (code) => (code === 0 ? resolve(output) : reject(new Error(`exit ${code}\n${output}`))));
    });
  }

  rows(table: 'memories' | 'quarantine' | 'sync_queue'): Row[] {
    const db = new Database(this.file('.shieldcortex', 'memories.db'), { readonly: true, timeout: 5000 });
    try { return db.prepare(`SELECT * FROM ${table} ORDER BY id`).all() as Row[]; } finally { db.close(); }
  }

  calls(tool = 'remember'): Array<{ tool: string; args: Row }> {
    return this.lines(this.file('calls.jsonl')).map((l) => JSON.parse(l)).filter((c) => c.tool === tool);
  }

  /** The time limit of each call, in milliseconds, as the hook or the plugin gave it. */
  limits(): number[] {
    return this.lines(this.file('limits.jsonl')).map((l) => JSON.parse(l));
  }

  auditRows(type = 'memory'): Row[] {
    const dir = this.file('.shieldcortex', 'audit');
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir).filter((f) => f.startsWith('realtime-'))
      .flatMap((f) => this.lines(path.join(dir, f))).map((l) => JSON.parse(l)).filter((r) => r.type === type);
  }

  /** The texts counted as saved, or none when there is no list. */
  list(): Row[] {
    const file = this.file('.shieldcortex', LIST_FILE);
    return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : [];
  }

  private lines(file: string): string[] {
    return fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter(Boolean) : [];
  }
}

/** Make the homes of one test, and remove them after it. */
export function homes(): { make: (config?: Record<string, unknown>) => SaveHome; removeAll: () => void } {
  const made: SaveHome[] = [];
  return {
    make: (config) => { const home = new SaveHome(config); made.push(home); return home; },
    removeAll: () => { for (const home of made.splice(0)) home.remove(); },
  };
}

export interface Receiver {
  url: string;
  requests: Array<{ path: string; body: string }>;
  status: number;
  answer: string;
  close: () => Promise<void>;
}

/** A local HTTP server that records every request. */
export async function startReceiver(answer = '{}'): Promise<Receiver> {
  const receiver: Receiver = { url: '', requests: [], status: 200, answer, close: async () => {} };
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      receiver.requests.push({ path: req.url ?? '', body });
      res.writeHead(receiver.status, { 'Content-Type': 'application/json' });
      res.end(receiver.answer);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  receiver.url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  receiver.close = () => new Promise((resolve) => { server.closeAllConnections(); server.close(() => resolve()); });
  return receiver;
}
