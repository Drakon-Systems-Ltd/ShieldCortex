/**
 * Set-up for the suites on what a search changes: the real store, search, tools
 * and dashboard routes on a database in memory. Only the vector of a query is
 * fixed, as an embedding model gives it for related texts.
 */
import { jest } from '@jest/globals';
import type { Memory } from '../memory/types.js';

process.env.SHIELDCORTEX_SKIP_EMBEDDINGS = '1';
export const VECTOR = new Float32Array(384).fill(0.05);
let onQueryVector = (): void => {};
/** Run `change` whenever the vector of a query is asked for, until `close`. */
export function whenQueryVectorIsRead(change: () => void): void {
  onQueryVector = change;
}
const actualEmbedding = await import('../memory/embedding.js');
jest.unstable_mockModule('../memory/embedding.js', () => ({
  ...actualEmbedding,
  initEmbeddings: async () => true,
  getCachedQueryEmbedding: async () => {
    onQueryVector();
    return VECTOR;
  },
}));

const { closeDatabase, getDatabase, initDatabase } = await import('../database/init.js');
export const store = await import('../memory/store.js');
const { executeRecall } = await import('../tools/recall.js');
const { executeForget } = await import('../tools/forget.js');
const { executeGetContext } = await import('../tools/context.js');
const { ShieldCortexMemory } = await import('../integrations/langchain.js');
const { registerMemoryRoutes } = await import('../api/routes/memories.js');
export const { pause, resume } = await import('../api/control.js');

export { getDatabase };
export type Row = Record<string, unknown>;
export type RecallInput = Parameters<typeof executeRecall>[0];
export type ForgetInput = Parameters<typeof executeForget>[0];
export const PROJECT = 'openclaw';

export const recall = (input: Partial<RecallInput>): ReturnType<typeof executeRecall> =>
  executeRecall({ project: PROJECT, limit: 10, mode: 'search', includeDecayed: false, includeGlobal: true, ...input });
export const forget = (input: Partial<ForgetInput>): ReturnType<typeof executeForget> =>
  executeForget({ project: PROJECT, dryRun: false, confirm: false, ...input });
export const getContext = (query?: string): ReturnType<typeof executeGetContext> =>
  executeGetContext({ project: PROJECT, format: 'summary', ...(query === undefined ? {} : { query }) });

/** A database in memory, or the given file. */
export function open(file = ':memory:'): void {
  jest.spyOn(console, 'log').mockImplementation(() => {});
  jest.spyOn(console, 'error').mockImplementation(() => {});
  jest.spyOn(console, 'warn').mockImplementation(() => {});
  initDatabase(file);
  resume();
}

export function close(): void {
  onQueryVector = () => {};
  resume();
  closeDatabase();
  jest.restoreAllMocks();
}

// ── The dashboard routes ─────────────────────────────────────────────────

type Handler = (request: unknown, response: unknown, next: (error?: unknown) => void) => unknown;
const routes = new Map<string, Handler[]>();
const collect = (method: string) => (route: string, ...handlers: Handler[]): void => {
  if (!routes.has(`${method} ${route}`)) routes.set(`${method} ${route}`, handlers);
};
const pass: Handler = (_request, _response, next) => next();
registerMemoryRoutes(
  { get: collect('GET'), post: collect('POST'), patch: collect('PATCH'), put: collect('PUT'), delete: collect('DELETE') } as never,
  { requireNotLocked: pass as never, requireIronDomeAction: (() => pass) as never },
);

/** Run the handlers of `METHOD route` in order and return its answer; an error status throws. */
export async function invokeRoute(
  route: string,
  request: { params?: Record<string, string>; query?: Record<string, string>; body?: Row },
): Promise<Row> {
  let status = 200;
  let answer: Row | undefined;
  const response = {
    status(code: number) { status = code; return response; },
    json(body: Row) { answer = body; return response; },
  };
  for (const handler of routes.get(route) ?? []) {
    await handler({ params: {}, query: {}, body: {}, get: () => undefined, ...request }, response, (error) => {
      if (error) throw error;
    });
    if (answer !== undefined) break;
  }
  if (status !== 200 || answer === undefined) throw new Error(`${route}: ${status} ${JSON.stringify(answer)}`);
  return answer;
}

// ── Memories ─────────────────────────────────────────────────────────────

export const rowsOf = (table: string): Row[] =>
  getDatabase().prepare(`SELECT * FROM ${table} ORDER BY id`).all() as Row[];
export const rowOf = (id: number): Row =>
  getDatabase().prepare('SELECT * FROM memories WHERE id = ?').get(id) as Row;

let sources = 0;

/** Add a memory with the vector of every query; `columns` are set on its row afterwards. */
export function add(input: { title: string; content: string } & Partial<Memory>, columns: Row = {}): number {
  const { title, content, project = PROJECT, category = 'note', scope } = input;
  // A trusted source of its own, so that no save meets the write-rate limit.
  const { id } = store.addMemory(
    { title, content, project, category, scope, type: 'long_term' },
    undefined,
    { type: 'user', identifier: `suite-${++sources}` },
    { sourceAttested: true },
  );
  const set = { embedding: Buffer.from(VECTOR.buffer), ...columns };
  getDatabase()
    .prepare(`UPDATE memories SET ${Object.keys(set).map((name) => `${name} = ?`).join(', ')} WHERE id = ?`)
    .run(...Object.values(set), id);
  // A save links similar memories by itself; the tests start without links.
  getDatabase().prepare('DELETE FROM memory_links').run();
  // Each test has a database of its own but the same ids, and the cooldown is per id.
  store.clearEnrichmentCooldown(id);
  return id;
}

export const ids = (memories: Array<{ id: number }> | undefined): number[] => (memories ?? []).map((memory) => memory.id);

// ── Callers of the search ────────────────────────────────────────────────

/** Every caller that searches with a text, through its real entry point. Each answers with the ids it found. */
export const SEARCHES: Array<[string, (query: string) => Promise<number[]>]> = [
  ['recall', async (query) => ids((await recall({ query })).memories)],
  ['get_context with a query', async (query) => ids((await getContext(query)).relevantMemories)],
  ['forget, dry run', async (query) => ids((await forget({ query, dryRun: true })).memories)],
  ['the dashboard search', async (query) =>
    ids((await invokeRoute('GET /api/memories', { query: { mode: 'search', query, project: PROJECT } })).memories as Memory[])],
  ['LangChain loadMemoryVariables', async (query) => {
    const { history } = await new ShieldCortexMemory({ project: PROJECT }).loadMemoryVariables({ input: query });
    return rowsOf('memories').filter((row) => history.includes(String(row.title))).map((row) => Number(row.id));
  }],
  ['recallWithEmbeddings', async (query) => ids(await store.recallWithEmbeddings(query, { project: PROJECT }))],
  ['searchMemories', async (query) =>
    ids((await store.searchMemories({ query, project: PROJECT })).map((result) => result.memory))],
  ['searchMemoriesExplained', async (query) =>
    ids((await store.searchMemoriesExplained({ query, project: PROJECT })).map((result) => result.memory))],
];
