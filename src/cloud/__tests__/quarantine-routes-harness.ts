/** The real dashboard routes for the quarantine sync suites. Import the cloud harness first. */
import type { MemoryInput } from '../../memory/types.js';
import './quarantine-cloud-harness.js';

const { registerAdminRoutes } = await import('../../api/routes/admin.js');
const { registerMemoryRoutes } = await import('../../api/routes/memories.js');

type Next = (error?: unknown) => void;
type Handler = (request: unknown, response: unknown, next: Next) => unknown;

const routes = new Map<string, Handler[]>();
const collect = (method: string) => (route: string, ...handlers: Handler[]): void => {
  if (!routes.has(`${method} ${route}`)) routes.set(`${method} ${route}`, handlers);
};
const ignore = (): void => {};
const app = { post: collect('POST'), patch: collect('PATCH'), get: collect('GET'), put: ignore, delete: ignore, use: ignore };
const pass: Handler = (_request, _response, next) => next();

registerAdminRoutes(app as never, {
  brainWorker: {} as never,
  requireNotLocked: pass as never,
  requireProFeature: (() => pass) as never,
  requireIronDomeAction: (() => pass) as never,
});
registerMemoryRoutes(app as never, {
  requireNotLocked: pass as never,
  requireIronDomeAction: (() => pass) as never,
});

export interface RouteRequest {
  params?: Record<string, string>;
  query?: Record<string, string>;
  body?: Partial<MemoryInput> | Record<string, unknown>;
}

/** Run the handlers of `METHOD route` in order and return its answer; an error status throws. */
export async function invokeRoute(route: string, request: RouteRequest = {}): Promise<Record<string, unknown>> {
  const handlers = routes.get(route);
  if (!handlers) throw new Error(`no such route: ${route}`);
  let status = 200;
  let answer: Record<string, unknown> | undefined;
  const response = {
    status(code: number) { status = code; return response; },
    json(body: Record<string, unknown>) { answer = body; return response; },
  };
  for (const handler of handlers) {
    await handler({ params: {}, query: {}, body: {}, get: () => undefined, ...request }, response, (error) => {
      if (error) throw error;
    });
    if (answer !== undefined) break;
  }
  if (status !== 200 || answer === undefined) throw new Error(`${route}: ${status} ${JSON.stringify(answer)}`);
  return answer;
}
