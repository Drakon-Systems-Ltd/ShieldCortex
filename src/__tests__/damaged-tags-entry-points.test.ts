/**
 * A database file with one good memory beside some with damaged tags, read
 * through the main ways in. The tag filter and the links by tag need an SQL
 * function on their connection, so the ones that have them run them here. The
 * others show that they still find the memories.
 *
 * The command line, the dashboard and the hooks run as child processes. They
 * use the built package in `dist`, which has to be there already.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { execFile, spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { fileURLToPath, pathToFileURL } from 'url';
import Database from 'better-sqlite3';
import ts from 'typescript';
import { SHARED_TAG, TAG_SHAPES } from './stored-tag-shapes.js';

// Before the imports, so that nothing can take a path from the real home folder.
const home = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-entry-points-'));
const configDir = path.join(home, '.shieldcortex');
const file = path.join(configDir, 'memories.db');
const PROJECT = 'harbour-office';
const previousEnv = { ...process.env };
// The MCP server also takes its caller from the environment, and what a caller may read
// depends on it: here it is always a command line session, on every machine.
for (const name of Object.keys(process.env)) if (/^(SHIELDCORTEX|CLAUDE|CODEX)_/.test(name)) delete process.env[name];
Object.assign(process.env, {
  HOME: home, USERPROFILE: home, SHIELDCORTEX_CONFIG_DIR: configDir, SHIELDCORTEX_PROJECT_KEY: PROJECT,
  SHIELDCORTEX_SKIP_EMBEDDINGS: '1', SHIELDCORTEX_SKIP_SELF_HEAL: '1', SHIELDCORTEX_SKIP_UPDATE_CHECK: '1',
  CLAUDE_CODE_ENTRYPOINT: 'cli',
});
jest.spyOn(os, 'homedir').mockReturnValue(home);

const { Client } = await import('@modelcontextprotocol/sdk/client/index.js');
const { InMemoryTransport } = await import('@modelcontextprotocol/sdk/inMemory.js');
const { closeDatabase, getDatabase, initDatabase } = await import('../database/init.js');
const { executeRecall } = await import('../tools/recall.js');
const { createServer } = await import('../server.js');
const { discoverMissingLinks } = await import('../worker/link-discovery.js');

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const schema = fs.readFileSync(path.join(root, 'src', 'database', 'schema.sql'), 'utf-8');
const shape = (name: string) => TAG_SHAPES.find((each) => each.name === name)!;

const GOOD = { title: 'Lantern rota for the pier', content: 'The lantern rota for the pier is kept in the blue folder.', stored: `["${SHARED_TAG}"]`, kept: [SHARED_TAG] };
const NESTED = { title: 'Winter evenings', content: 'Every lantern rota lists who opens the quay gate at dusk.', ...shape('list nested deeper than SQLite reads') };
const PLAIN = { title: 'Summer evenings', content: 'Ask the boat crew which lantern rota hangs beside their stove.', ...shape('plain text') };
const BYTES = { title: 'Spare keys', content: 'A copied lantern rota sits under the counter with two keys.', ...shape('no bytes') };
const ROWS = [GOOD, NESTED, PLAIN, BYTES];
/** Damaged, but with a tag that can be read: found by the tag, like the good one. */
const TAGGED = [GOOD.title, NESTED.title].sort();
const EVERY = ROWS.map(({ title }) => title).sort();
const NEW = { title: 'Quay painting plan', content: 'Repaint the railings in spring before visitors arrive.' };

function createFile(at: string): void {
  const db = new Database(at);
  db.exec(schema);
  const insert = db.prepare(`
    INSERT INTO memories (uuid, type, title, content, project, tags, salience, defence_verdict, source_attested, content_form, host_id, agent_id)
    VALUES (?, 'long_term', ?, ?, ?, ?, 0.9, 'allow', 1, 'fact', 'host-a', 'agent-a')
  `);
  for (const { title, content, stored } of ROWS) insert.run(`suite-${title}`, title, content, PROJECT, stored);
  db.close();
}

/** Each link as the titles of both ends and its strength, read from the file on a connection of its own. */
function linksIn(at: string): Array<[string, string, number]> {
  const db = new Database(at, { readonly: true });
  try {
    return db.prepare(`
      SELECT s.title, t.title, l.strength FROM memory_links l
      JOIN memories s ON s.id = l.source_id JOIN memories t ON t.id = l.target_id
    `).raw().all().sort() as Array<[string, string, number]>;
  } finally {
    db.close();
  }
}
/** The links that a memory with the tag must get when it is saved. A recall links the memories that it finds by itself. */
function expectLinksOfNew(at = file): void {
  expect(linksIn(at).filter(([from]) => from === NEW.title)).toEqual(TAGGED.map((title) => [NEW.title, title, 0.5]));
}
const titlesIn = (text: string): string[] => EVERY.filter((title) => text.includes(title));

/** A recall by the tag must succeed and give exactly the memories whose tag can be read. */
async function recallByTag(): Promise<void> {
  const result = await executeRecall({
    query: 'lantern rota', project: PROJECT, tags: [SHARED_TAG], limit: 10, mode: 'search',
    includeDecayed: false, includeGlobal: true, source: { type: 'cli', identifier: 'peer' },
  });
  expect(result.error).toBeUndefined();
  expect(new Map(result.memories?.map(({ title, tags }) => [title, tags])))
    .toEqual(new Map([[GOOD.title, GOOD.kept], [NESTED.title, NESTED.kept]]));
}

/** Run a script of the package until it ends, and give its output. An error, or no output, fails the test with the exit code and the error text. */
function run(args: string[], { input = '', env = {} }: { input?: string; env?: Record<string, string> } = {}): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = execFile(process.execPath, args, { cwd: home, env: { ...process.env, ...env }, timeout: 60_000 }, (error, stdout, stderr) => {
      if (!error && stdout) resolve(stdout);
      else reject(new Error(`${path.basename(args[0])} ended with ${error ? error.code ?? error.signal : 0}\nstderr: ${stderr}\nstdout: ${stdout}`));
    });
    child.stdin!.on('error', () => { /* it ended before it read its input */ });
    child.stdin!.end(input);
  });
}

const logged: string[] = [];
beforeEach(() => {
  fs.mkdirSync(configDir, { recursive: true });
  createFile(file);
  logged.length = 0;
  for (const method of ['log', 'error', 'warn'] as const) {
    jest.spyOn(console, method).mockImplementation((...args: unknown[]) => { logged.push(args.map(String).join(' ')); });
  }
});
afterEach(() => {
  closeDatabase();
  for (const method of ['log', 'error', 'warn'] as const) (console[method] as unknown as { mockRestore(): void }).mockRestore();
  fs.rmSync(configDir, { recursive: true, force: true });
});
afterAll(() => {
  jest.restoreAllMocks();
  for (const name of Object.keys(process.env)) if (!(name in previousEnv)) delete process.env[name];
  Object.assign(process.env, previousEnv);
  fs.rmSync(home, { recursive: true, force: true });
});

describe('in this process', () => {
  it('the library: a recall by tag on a file that it opened', async () => {
    initDatabase(file);
    await recallByTag();
  });

  // A file that is open cannot be replaced on Windows.
  (process.platform === 'win32' ? it.skip : it)('a recall by tag after the file was replaced, on the new connection', async () => {
    const first = initDatabase(file);
    await recallByTag();
    const replacement = path.join(configDir, 'replacement.db');
    createFile(replacement);
    // The old file goes away together with its companions, as when a damaged database is set aside.
    for (const end of ['', '-wal', '-shm']) if (fs.existsSync(file + end)) fs.renameSync(file + end, `${file}.old${end}`);
    fs.renameSync(replacement, file);
    await recallByTag();
    expect(first.open).toBe(false);
    expect(getDatabase()).not.toBe(first);
    expect(logged.join('\n')).toContain('Live database file replaced');
  });

  it('the link discovery of the worker', () => {
    initDatabase(file);
    expect(discoverMissingLinks(10)).toBe(2);
    expect(linksIn(file)).toEqual([[GOOD.title, NESTED.title, 0.5], [NESTED.title, GOOD.title, 0.5]]);
    expect(logged.join('\n')).not.toContain('Link discovery failed');
  });

  it('a save inside a transaction, as the first thing that needs the links', async () => {
    const { addMemory } = await import('../memory/store.js');
    const db = initDatabase(file);
    db.transaction(() => { addMemory({ ...NEW, type: 'long_term', category: 'note', project: PROJECT, tags: [SHARED_TAG] }); })();
    expectLinksOfNew();
  });

  it('the MCP server: its recall tool with tags, and the links of a memory that its remember tool saves', async () => {
    // The server starts a clean-up that repeats every few hours. Nothing stops it, so this process would not end.
    const repeat = jest.spyOn(globalThis, 'setInterval');
    const server = createServer(file);
    const timers = repeat.mock.results.map(({ value }) => value as NodeJS.Timeout);
    repeat.mockRestore();
    const client = new Client({ name: 'suite', version: '1.0.0' });
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    const call = async (name: string, args: Record<string, unknown>): Promise<string> => {
      const result = await client.callTool({ name, arguments: args });
      expect(result.isError).toBeFalsy();
      return (result.content as Array<{ text: string }>).map(({ text }) => text).join('\n');
    };
    try {
      await server.connect(serverSide);
      await client.connect(clientSide);
      expect(titlesIn(await call('recall', { query: 'lantern rota', project: PROJECT, tags: [SHARED_TAG] }))).toEqual(TAGGED);
      expect(titlesIn(await call('recall', { query: 'lantern rota', project: PROJECT }))).toEqual(EVERY);
      await call('remember', { ...NEW, project: PROJECT, tags: [SHARED_TAG] });
      expectLinksOfNew();
    } finally {
      timers.forEach(clearInterval);
      await client.close();
      await server.close();
    }
  });

  it('the OpenClaw hook handler, which opens the file read-only', async () => {
    fs.writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({
      binaryPath: path.join(root, 'dist', 'index.js'),
      memory: { inject: { mode: 'start', nativeContract: 'sc_only', hostId: 'host-a', agentId: 'agent-a' } },
    }));
    // OpenClaw loads the source of the handler, so that is what runs here.
    const source = path.join(root, 'hooks', 'openclaw', 'cortex-memory');
    const hook = path.join(configDir, 'hook');
    fs.mkdirSync(hook);
    fs.writeFileSync(path.join(hook, 'handler.mjs'), ts.transpileModule(
      fs.readFileSync(path.join(source, 'handler.ts'), 'utf-8'),
      { compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 } },
    ).outputText);
    fs.copyFileSync(path.join(source, 'runtime.mjs'), path.join(hook, 'runtime.mjs'));
    const { default: handler } = await import(pathToFileURL(path.join(hook, 'handler.mjs')).href) as
      { default: (event: unknown) => Promise<void> };
    const bootstrapFiles: Array<{ name: string; content: string }> = [];
    await handler({ type: 'agent', action: 'bootstrap', sessionKey: 'suite', context: { workspaceDir: home, bootstrapFiles } });
    const pack = bootstrapFiles.filter(({ name }) => name === 'SHIELDCORTEX_INJECT_PACK.md');
    expect(pack).toHaveLength(1);
    for (const { content } of ROWS) expect(pack[0].content).toContain(content);
  });
});

describe('as a process of its own', () => {
  it('the command line: the links of a memory that `remember` saves', async () => {
    // From a source checkout the command line refuses the database at the default path, so it gets one with another name.
    const other = path.join(configDir, 'other.db');
    createFile(other);
    const stdout = await run([
      path.join(root, 'dist', 'index.js'), 'remember', NEW.title, '--content', NEW.content, '--tags', SHARED_TAG, '--project', PROJECT, '--json',
    ], { env: { CLAUDE_MEMORY_DB: other } });
    expect(JSON.parse(stdout)).toMatchObject({ success: true });
    expectLinksOfNew(other);
  }, 90_000);

  it('the hook that recalls for a prompt', async () => {
    fs.writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({ proactiveRecall: true }));
    const stdout = await run([path.join(root, 'scripts', 'prompt-recall-hook.mjs')],
      { input: JSON.stringify({ prompt: 'who keeps the lantern rota for the pier in the blue folder', cwd: home, session_id: null }) });
    expect(stdout).toContain(GOOD.content);
  }, 90_000);

  it('the hook at the start of a session', async () => {
    // Its two background checks would go on after the hook has ended, on the file of the next test.
    fs.writeFileSync(path.join(configDir, 'config.json'), JSON.stringify({ sessionStart: { agentConfigWatch: false, mcpToolCheck: false } }));
    const stdout = await run([path.join(root, 'scripts', 'session-start-hook.mjs')],
      { input: JSON.stringify({ source: 'startup', cwd: home, session_id: 'suite' }) });
    for (const { title } of ROWS) expect(stdout).toContain(title);
  }, 90_000);

  it('the dashboard: its search, and the links of a memory that is saved through it', async () => {
    // The server does not say which port it got, so the child reads that from its socket.
    const start = `
      import net from 'node:net';
      const { listen } = net.Server.prototype;
      net.Server.prototype.listen = function (...args) {
        this.once('listening', () => process.send({ port: this.address().port }));
        return listen.apply(this, args);
      };
      const { startVisualizationServer } = await import(${JSON.stringify(pathToFileURL(path.join(root, 'dist', 'api', 'visualization-server.js')).href)});
      startVisualizationServer(${JSON.stringify(file)});
    `;
    const child = spawn(process.execPath, ['--input-type=module', '--eval', start], {
      cwd: home, env: { ...process.env, PORT: '0', SHIELDCORTEX_HOST: '127.0.0.1' }, stdio: ['ignore', 'ignore', 'pipe', 'ipc'], timeout: 60_000,
    });
    let stderr = '';
    child.stderr!.on('data', (chunk) => { stderr += String(chunk); });
    const ended = new Promise<unknown>((resolve) => { child.once('close', (code, signal) => resolve(code ?? signal)); });
    try {
      const port = await new Promise<number>((resolve, reject) => {
        child.once('message', (message) => resolve((message as { port: number }).port));
        child.once('error', reject);
        void ended.then((how) => reject(new Error(`the server ended with ${how}: ${stderr}`)));
      });
      const ask = async (route: string, options: RequestInit = {}): Promise<{ status: number; body: any }> => {
        let reply = 'no reply';
        try {
          const response = await fetch(`http://127.0.0.1:${port}${route}`, { ...options, signal: AbortSignal.timeout(30_000) });
          reply = `${response.status}`;
          const text = await response.text();
          reply += `: ${text}`;
          if (!response.ok) throw new Error('not an OK reply');
          return { status: response.status, body: JSON.parse(text) };
        } catch (error) {
          const how = await Promise.race([ended.then((end) => `ended with ${end}`), new Promise((resolve) => { setTimeout(resolve, 1_000, 'still runs'); })]);
          throw new Error(`${route} gave ${reply}\n${error}\nthe server ${how}\nstderr: ${stderr}`);
        }
      };
      const headers = { authorization: `Bearer ${(await ask('/api/auth/session-token')).body.token}`, 'content-type': 'application/json' };

      const search = `/api/memories?${new URLSearchParams({ mode: 'search', query: 'lantern rota', project: PROJECT })}`;
      const found = await ask(search, { headers });
      expect(found.status).toBe(200);
      expect(new Map(found.body.memories.map((memory: { title: string; tags: string[] }) => [memory.title, memory.tags])))
        .toEqual(new Map(ROWS.map(({ title, kept }) => [title, kept])));

      const saved = await ask('/api/memories', {
        method: 'POST', headers, body: JSON.stringify({ ...NEW, type: 'long_term', project: PROJECT, tags: [SHARED_TAG] }),
      });
      expect(saved.status).toBe(201);
      expectLinksOfNew();
    } finally {
      child.kill();
      await ended;
    }
  }, 90_000);
});
