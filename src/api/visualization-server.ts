/**
 * Visualization API Server
 *
 * Provides REST endpoints and WebSocket for the Brain Dashboard.
 * Runs alongside or instead of the MCP server.
 */

import express, { Request, Response } from 'express';
import cors from 'cors';
import { createServer } from 'http';
import { existsSync, unlinkSync } from 'fs';
import { homedir } from 'os';
import { resolve, join } from 'path';
import {
  TOKEN_FILE,
  cleanupSessionToken,
  envApiToken,
  generateSessionToken,
  getSessionToken,
  validateSessionToken,
  writeSessionTokenFile,
} from './session-token.js';
import {
  evaluateBindPolicy,
  formatBindPolicyDiagnostic,
  isLoopbackHost,
  NON_LOOPBACK_ALLOW_ENV,
} from './bind-policy.js';
import { allowedHostsFromEnv, HOST_NOT_ALLOWED_MESSAGE, installHostCheck, type HostRefusal } from './host-check.js';
import { WebSocketServer, WebSocket } from 'ws';
import { getDatabase, initDatabase, checkpointWal } from '../database/init.js';
import { MemoryConfig, DEFAULT_CONFIG } from '../memory/types.js';
import { getRecentMemories, getMemoryStats, rowToMemory, updateDecayScores } from '../memory/store.js';
import { calculateDecayedScore } from '../memory/decay.js';
import { deepRedactRestrictedContent, redactRestrictedForDisplay } from '../defence/trust/read-guard.js';
import { redactRestrictedResponses } from './redact-response.js';
import {
  memoryEvents,
  MemoryEvent,
  emitDecayTick,
  getUnprocessedEvents,
  markEventsProcessed,
  cleanupOldEvents,
} from './events.js';
import { BrainWorker } from '../worker/brain-worker.js';
import { isPaused, isKillSwitchActive, getKillSwitchMeta, activateKillSwitch, deactivateKillSwitch } from './control.js';
import { getRunningVersion } from './version.js';
import { runDefencePipeline } from '../defence/pipeline.js';
import { DEFAULT_DEFENCE_CONFIG } from '../defence/types.js';
import type { DefenceSource, DefenceConfig } from '../defence/types.js';
import { queryAgentOperations } from '../defence/audit/queries.js';
import { logAudit } from '../defence/audit/index.js';
import { getCloudConfig, getTrustedSkills, addTrustedSkill, removeTrustedSkill, getDeviceId, getDeviceName, getDefenceMode } from '../cloud/config.js';
import { scanSkill, scanSkillContent, discoverSkillFiles } from '../defence/skill-scanner/index.js';
import { getIronDomeStatus, activateIronDome, deactivateIronDome, scanForInjection, logIronDomeAudit, updateIronDomeConfig } from '../defence/iron-dome/index.js';
import type { IronDomeProfile } from '../defence/iron-dome/index.js';
import { requireFeature, FeatureGatedError } from '../license/gate.js';
import type { GatedFeature } from '../license/gate.js';
import type { FeatureGatedResponse } from '../license/types.js';
import { registerAdminRoutes } from './routes/admin.js';
import { registerGraphRoutes } from './routes/graph.js';
import { registerIncidentRoutes } from './routes/incidents.js';
import { registerMemoryRoutes } from './routes/memories.js';
import { registerRecallRoutes } from './routes/recall.js';
import { registerSystemRoutes } from './routes/system.js';
import { registerXRayRoutes } from './routes/xray.js';
import { registerXRayFindingRoutes } from './routes/xray-findings.js';
import { registerDigestRoutes } from './routes/digest.js';
import { registerSessionRoutes } from './routes/sessions.js';
import { createIronDomeRouteGuard } from './iron-dome-route-guard.js';
import { isLateBlock } from './action-guard-refusals.js';
import { readActionGuardRequest, readRequest } from './action-guard-request.js';
import { ActionGuardWorkers, answerWithoutVerdict } from './action-guard-workers.js';
import { installRequestClock, requestStart } from './request-clock.js';
import { readAndClearDetectionEvents } from '../xray/activity.js';
import { classifySqlQuery } from './sql-classifier.js';

const PORT = process.env.PORT || 3001;

// ── Defence source whitelist (Fix #13 / #306) ───────────────────────────────
// The DefenceSource.type field is part of the threat-model surface — caller-
// controlled `source.type` values pollute Iron Dome dashboards and audit
// queries. Normalise unknown values to 'api' silently (defence in depth) and
// cap identifier length to avoid log-explosion attacks.
//
// `user` is intentionally omitted: it is the top of the trust ladder and must
// never be self-declarable. MCP already rejects it; REST used to honour it.
const ALLOWED_DEFENCE_SOURCE_TYPES: ReadonlyArray<DefenceSource['type']> = [
  'cli', 'hook', 'email', 'web', 'agent', 'file', 'api', 'tool_response',
] as const;
const MAX_SOURCE_IDENTIFIER_LENGTH = 200;

/**
 * Normalise an incoming `source` object from a REST request body into a
 * trusted `DefenceSource`.
 *
 * - Unknown `type` values fall back to `'api'` (no rejection — defence in depth)
 * - `identifier` longer than {@link MAX_SOURCE_IDENTIFIER_LENGTH} is truncated
 *   with an ellipsis ("…") so the truncation is visible in audit logs
 * - Non-string identifiers fall back to `'rest-api'`
 *
 * Exported for unit tests.
 */
export function normaliseDefenceSource(raw: unknown): DefenceSource {
  const candidate = (raw ?? {}) as { type?: unknown; identifier?: unknown };

  const rawType = typeof candidate.type === 'string' ? candidate.type : undefined;
  const type: DefenceSource['type'] =
    rawType && (ALLOWED_DEFENCE_SOURCE_TYPES as ReadonlyArray<string>).includes(rawType)
      ? (rawType as DefenceSource['type'])
      : 'api';

  const rawIdentifier = typeof candidate.identifier === 'string' ? candidate.identifier : 'rest-api';
  const identifier =
    rawIdentifier.length > MAX_SOURCE_IDENTIFIER_LENGTH
      ? rawIdentifier.slice(0, MAX_SOURCE_IDENTIFIER_LENGTH - 1) + '…'
      : rawIdentifier;

  return { type, identifier };
}

/**
 * Catch-all path for unmatched `/api/...` requests.
 *
 * express 5 carries path-to-regexp v8, which rejects the bare `*` this used to
 * be written as (`'/api/*'` now throws at registration). `'/api/{*splat}'` is
 * the express 5 spelling with the same match set as express 4's `'/api/*'`:
 * every path under `/api/` including the bare `/api/`, while `/api` and
 * `/apix` still fall through to the dashboard shell. `'/api/*splat'` is NOT
 * equivalent — it misses `/api/`. Pinned by express5-api-routing.test.ts.
 */
const API_CATCH_ALL_PATH = '/api/{*splat}';

/**
 * The one normalised view of a request path that the auth gate, the public-path
 * exemptions and the API catch-all all reason over (#474).
 *
 * express route matching is case-INSENSITIVE by default, so `/API/memories`
 * reaches the `/api/memories` handler. The auth gate used to ask
 * `req.path.startsWith('/api/')` — a case-SENSITIVE question about a
 * case-insensitive router — and so every uppercase spelling of every protected
 * route answered with data and no `Authorization` header at all: `/API/memories`
 * returned the memory list, `/API/gated-stats` returned the counters. Two checks
 * over the same request must not be allowed to disagree, so there is exactly one
 * definition of "this is an API path" here and both use it.
 *
 * Lowercasing is the right normalisation because it is exactly the equivalence
 * express applies: path-to-regexp compiles the route to a RegExp with the `i`
 * flag and no `u` flag, whose canonicalisation never folds a non-ASCII code
 * point onto an ASCII one. Turning on `case sensitive routing` instead would
 * change the behaviour of every route in the app and would still leave the gate
 * and the router asking different questions.
 *
 * Percent-encoding is untouched: `%2E` lowercases to the literal triple `%2e`
 * and is never decoded, so normalising cannot manufacture a traversal that the
 * raw path did not already contain.
 */
function apiPathView(path: string): string {
  return path.toLowerCase();
}

/**
 * Does this request address the JSON API surface, in any spelling express will
 * route to it? This is the set the auth gate protects and, by construction, the
 * set `API_CATCH_ALL_PATH` matches — `api-auth-path-normalisation.test.ts` pins
 * the two as equal against a real express router.
 */
function isApiRequestPath(path: string): boolean {
  return apiPathView(path).startsWith('/api/');
}

/**
 * Is this one of the endpoints that never needs auth, in any spelling express
 * will route to it? Entries in `publicPaths` are lowercase with no trailing
 * slash.
 *
 * The exemption has to match the router's equivalence exactly — no wider (that
 * is a bypass) and no narrower (that is `/api/health/` answering 401 while the
 * identical handler answers 200 one slash earlier).
 */
function isPublicApiPath(path: string, publicPaths: readonly string[]): boolean {
  const view = apiPathView(path);
  // express's non-strict routing accepts exactly ONE optional trailing slash:
  // `/api/health/` reaches the `/api/health` handler, `/api/health//` does not.
  const canonical =
    view.length > 1 && view.endsWith('/') && !view.endsWith('//') ? view.slice(0, -1) : view;
  return publicPaths.includes(canonical);
}

/**
 * Restore express-4 `req.body` semantics for requests no body parser claimed
 * (#466, express 4 -> 5).
 *
 * body-parser 1.x (express 4) initialised `req.body` to `{}` for every request
 * and only replaced it when a parser matched. body-parser 2.x (express 5) leaves
 * it `undefined` instead. Nothing in this server sends a body-less request down
 * a different path on purpose, but ~20 mutating handlers destructure `req.body`
 * directly, so on express 5 any client that omits `Content-Type:
 * application/json` turned a clean `400 {"error":"... is required"}` into a
 * `500 TypeError: Cannot destructure property '...' of 'req.body' as it is
 * undefined` — measured on the booted server at e9a8e1a8 for `/api/v1/scan`,
 * `/api/sql`, `/api/memories`, `/api/iron-dome/activate`, `/api/cloud/config`,
 * `PATCH /api/xray/findings/:id` and 14 more.
 *
 * One middleware rather than 30 guards at the destructuring sites: the defect is
 * a single changed default, the handlers were all correct against the default
 * they were written for, and 30 `?? {}` patches would leave the 31st handler —
 * the next one anybody writes — carrying the bug again. Registered immediately
 * after the parsers so every route, present and future, sees the same shape.
 *
 * It cannot mask a parse failure: a body that IS present but malformed makes
 * `express.json()` call `next(err)`, which skips the rest of the chain including
 * this, and lands on `apiJsonErrorHandler`.
 */
function defaultEmptyBody(req: Request, _res: Response, next: (err?: unknown) => void): void {
  if (req.body === undefined) {
    req.body = {};
  }
  next();
}

/**
 * A client-error status carried by an express error, or `undefined`.
 *
 * `http-errors` — which body-parser uses — tags its errors with `status` and
 * `statusCode`. Those are genuine 4xx client errors (malformed JSON body 400,
 * oversized payload 413, unsupported charset 415) and express 5's default
 * handler already answers them with the right code; only the HTML stack-trace
 * body is wrong. Honouring the tag keeps the status honest, because reporting a
 * caller's malformed JSON as a 500 would be a fresh defect of its own.
 */
function clientErrorStatus(err: unknown): number | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const tagged = err as { status?: unknown; statusCode?: unknown };
  const raw = typeof tagged.status === 'number' ? tagged.status : tagged.statusCode;
  if (typeof raw !== 'number' || !Number.isInteger(raw)) return undefined;
  return raw >= 400 && raw <= 499 ? raw : undefined;
}

/** The exact response a server-authored error asks the API plane to send. */
interface ApiErrorResponse {
  status: number;
  error: string;
  code: string;
}

/**
 * The response a server-authored error names for the API plane, or `undefined`.
 *
 * `clientErrorStatus` gets the status right for anything `http-errors` tagged,
 * but every one of those answers `{"error":"Bad request","code":"BAD_REQUEST"}`
 * — which is the wrong thing to tell a caller whose ORIGIN was refused. A CORS
 * refusal is a decision about the caller, knowable to them, and naming it costs
 * nothing. So an error raised by THIS module may carry the exact response to
 * send.
 *
 * It carries its own status rather than an `http-errors` `status` tag on
 * purpose. express hands non-API errors to `finalhandler`, which reads
 * `err.status` too — so tagging the error would ALSO move what the dashboard
 * shell answers for a rejected origin, and this change is scoped to the JSON
 * plane exactly as the rest of `apiJsonErrorHandler` is. Non-API paths keep the
 * status they had.
 *
 * `apiError` is only ever attached here, and only ever as a module-level
 * literal: nothing from the request is copied into one, so honouring it cannot
 * become an echo of attacker-controlled text (the rejected origin goes to the
 * server log, in the error's message, and no further). No dependency sets the
 * key — body-parser and http-errors tag `status`/`statusCode`/`type`/`expose`.
 */
function apiAuthoredResponse(err: unknown): ApiErrorResponse | undefined {
  if (typeof err !== 'object' || err === null) return undefined;
  const authored = (err as { apiError?: unknown }).apiError;
  if (typeof authored !== 'object' || authored === null) return undefined;
  const { status, error, code } = authored as { status?: unknown; error?: unknown; code?: unknown };
  if (typeof status !== 'number' || !Number.isInteger(status) || status < 400 || status > 599) {
    return undefined;
  }
  if (typeof error !== 'string' || typeof code !== 'string') return undefined;
  return { status, error, code };
}

/** What a request under a host name that is not allowed is told. */
const HOST_NOT_ALLOWED_RESPONSE: HostRefusal = {
  contentType: 'application/json; charset=utf-8',
  body: JSON.stringify({ error: HOST_NOT_ALLOWED_MESSAGE, code: 'HOST_NOT_ALLOWED' }),
};

/** What a caller whose origin is not allowed is told. A literal, deliberately. */
const CORS_DENIED_RESPONSE: ApiErrorResponse = {
  status: 403,
  error: 'Origin not allowed',
  code: 'CORS_DENIED',
};

/**
 * The error the CORS origin callback refuses with (#466).
 *
 * `cors` has no way to answer a request itself: denying means `callback(err)`,
 * which becomes `next(err)`. A bare `Error` carries no status and no code, so a
 * refused origin was reported as `500 {"error":"Internal server error","code":
 * "INTERNAL"}` — a policy decision dressed up as a server fault, measured on the
 * booted server for `GET /api/health` with `Origin: http://evil.example`. On the
 * API plane it is now `403 {"error":"Origin not allowed","code":"CORS_DENIED"}`.
 *
 * The message names the origin for the operator's log; `apiError` does not.
 */
function corsDeniedError(origin: string): Error {
  return Object.assign(new Error(`Origin ${origin} not allowed by CORS`), {
    apiError: CORS_DENIED_RESPONSE,
  });
}

/**
 * Terminal error handler for the JSON API plane (#466).
 *
 * express's default error handler answers with an HTML page whose `<pre>` is the
 * error's stack trace. On this server that meant a `PATCH /api/xray/findings/1`
 * with no body replied `500 text/html` containing absolute filesystem paths for
 * the source tree AND `node_modules` — in an API whose catch-all exists
 * specifically so unmatched routes return JSON instead of express HTML. The same
 * leak reached a `400` for any malformed JSON body, on every path.
 *
 * So: for anything `isApiRequestPath` calls API — the one definition the auth
 * gate and the catch-all already share (#474) — the response is JSON with no
 * detail beyond the class of failure, and the stack goes to the server log
 * where the operator, not the caller, can read it. Non-API paths are handed back
 * to express so the dashboard shell keeps its default behaviour.
 *
 * Registered AFTER the catch-all, which is after every route: express dispatches
 * error middleware in registration order, so anything registered earlier would
 * only cover the routes declared above it.
 */
function apiJsonErrorHandler(
  err: unknown,
  req: Request,
  res: Response,
  next: (err?: unknown) => void,
): void {
  if (!isApiRequestPath(req.path)) {
    next(err);
    return;
  }
  // Server-side only. `req.originalUrl` is attacker-controlled, so it is logged
  // but never echoed.
  console.error(`[api] unhandled error on ${req.method} ${req.originalUrl}:`, err);
  // Something already started writing a response; there is no status left to
  // set, and express's default handler is the only thing that can destroy the
  // socket cleanly.
  if (res.headersSent) {
    next(err);
    return;
  }
  const authored = apiAuthoredResponse(err);
  if (authored !== undefined) {
    res.status(authored.status).json({ error: authored.error, code: authored.code });
    return;
  }
  const clientStatus = clientErrorStatus(err);
  if (clientStatus !== undefined) {
    res.status(clientStatus).json({ error: 'Bad request', code: 'BAD_REQUEST' });
    return;
  }
  res.status(500).json({ error: 'Internal server error', code: 'INTERNAL' });
}

export const __test__ = {
  ALLOWED_DEFENCE_SOURCE_TYPES,
  MAX_SOURCE_IDENTIFIER_LENGTH,
  API_CATCH_ALL_PATH,
  apiPathView,
  isApiRequestPath,
  isPublicApiPath,
  defaultEmptyBody,
  apiJsonErrorHandler,
  apiAuthoredResponse,
  corsDeniedError,
  CORS_DENIED_RESPONSE,
};

/**
 * In-memory counters for FEATURE_GATED (403) responses per feature.
 * Lightweight telemetry to detect noisy free-tier clients hammering gated endpoints.
 */
const gatedCounters: Record<string, number> = {};

/**
 * Express middleware that gates an endpoint behind a licence feature.
 * Wraps requireFeature() — one source of truth for tier checks.
 * Returns a structured 403 (FeatureGatedResponse) if the feature isn't enabled.
 * Under the Free + Enterprise model this only fires for genuinely
 * cloud/org-side features; every local feature is Free.
 */
function requireProFeature(feature: GatedFeature) {
  return (_req: Request, res: Response, next: (err?: unknown) => void) => {
    try {
      requireFeature(feature);
      next();
    } catch (err) {
      if (err instanceof FeatureGatedError) {
        gatedCounters[err.feature] = (gatedCounters[err.feature] || 0) + 1;
        const body: FeatureGatedResponse = {
          error: 'Feature requires an Enterprise licence',
          code: 'FEATURE_GATED',
          feature: err.feature,
          requiredTier: err.requiredTier,
          upgradeUrl: 'mailto:sales@drakonsystems.com',
        };
        return res.status(403).json(body);
      }
      next(err);
    }
  };
}

// Track connected WebSocket clients
const clients = new Set<WebSocket>();

// ── WebSocket hardening (Phase 17 B3) ───────────────────────────────────────
// This is a localhost dashboard socket, so the limits are deliberately tight.
//   - WS_MAX_PAYLOAD     caps a single inbound frame (the client only sends a
//                        tiny token in the query string; it never POSTs bulk
//                        data over the socket, so 1 MiB is generous).
//   - WS_MAX_CONNECTIONS rejects new sockets past a sane ceiling — one or two
//                        browser tabs is the norm; 50 absorbs reconnect churn.
//   - WS_HEARTBEAT_MS    ping/pong interval. A client that misses a round-trip
//                        is terminated so dead sockets don't leak.
export const WS_MAX_PAYLOAD = 1024 * 1024; // 1 MiB
export const WS_MAX_CONNECTIONS = 50;
export const WS_HEARTBEAT_MS = 30000;

/** A WebSocket augmented with the liveness flag the heartbeat toggles. */
type HeartbeatSocket = WebSocket & { isAlive?: boolean };

/**
 * Standard `ws` ping/pong heartbeat. Marks every socket alive on `pong`, and on
 * each tick terminates any socket that didn't answer the previous ping. The
 * returned interval is `unref()`'d so it never keeps the process alive on its
 * own, and is cleared automatically when the server closes. Exported for unit
 * testing (booting the full HTTP server in jest is impractical).
 */
export function setupWebSocketHeartbeat(
  wss: Pick<WebSocketServer, 'clients' | 'on'>,
  intervalMs: number = WS_HEARTBEAT_MS,
): NodeJS.Timeout {
  const interval = setInterval(() => {
    for (const client of wss.clients as Set<HeartbeatSocket>) {
      if (client.isAlive === false) {
        client.terminate();
        continue;
      }
      client.isAlive = false;
      try {
        client.ping();
      } catch {
        // Socket already gone — terminate defensively.
        try { client.terminate(); } catch { /* already closed */ }
      }
    }
  }, intervalMs);
  interval.unref?.();

  wss.on('close', () => clearInterval(interval));
  return interval;
}

/**
 * Handler for `POST /api/v1/scan`.
 *
 * Scans content through the defence pipeline. The `config` field on the
 * request body is intentionally ignored — runtime always uses the persisted
 * defence mode. Any attempt to override config is logged as a BLOCK with
 * RESTRICTED sensitivity so incident-triage queries surface it (Fix #13).
 *
 * Exported for unit tests.
 */
export function handleV1Scan(req: Request, res: Response): void {
  try {
    const { content, title, source } = req.body;
    if (!content || typeof content !== 'string') {
      res.status(400).json({ error: 'content (string) is required' });
      return;
    }

    // Log if caller tried to override config (potential tampering).
    // Fix #13: record as BLOCK / RESTRICTED so incident-triage queries
    // filtering on firewall_result IN ('BLOCK','QUARANTINE') surface
    // config-tampering attempts.
    if (req.body.config) {
      try {
        logAudit({
          memory_id: null,
          project: null,
          timestamp: new Date().toISOString(),
          source_type: 'api',
          source_identifier: 'rest-api',
          trust_score: 0,
          sensitivity_level: 'RESTRICTED',
          firewall_result: 'BLOCK',
          operation: 'write',
          anomaly_score: 0.5,
          threat_indicators: '["config_tampering"]',
          blocked_patterns: '[]',
          reason: 'config_override_attempt: scan endpoint config parameter ignored',
          fragmentation_score: null,
          pipeline_duration_ms: 0,
        });
      } catch { /* audit is best-effort */ }
    }

    // Fix #13: whitelist source.type and cap identifier length
    const defenceSource = normaliseDefenceSource(source);

    // Always use persisted config — no per-request overrides via HTTP
    const defenceConfig: DefenceConfig = { ...DEFAULT_DEFENCE_CONFIG, mode: getDefenceMode() };

    const result = runDefencePipeline(
      content,
      title ?? 'Untitled',
      defenceSource,
      defenceConfig,
      undefined,
      { quarantineSync: { mayBeSent: true, memories: [] } },
    );

    res.json(result);
  } catch (error) {
    res.status(500).json({ error: (error as Error).message });
  }
}

/**
 * Handler for `POST /api/v1/scan/batch`.
 *
 * Scans up to 100 items in one request. Like {@link handleV1Scan}, the
 * `config` field is intentionally ignored; source is normalised through
 * {@link normaliseDefenceSource} (Fix #13).
 *
 * Exported for unit tests.
 */
export function handleV1ScanBatch(req: Request, res: Response): void {
  try {
    const { items, source } = req.body;
    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: 'items (array) is required' });
      return;
    }
    if (items.length > 100) {
      res.status(400).json({ error: 'Maximum 100 items per batch' });
      return;
    }

    // Fix #13: whitelist source.type and cap identifier length
    const defenceSource = normaliseDefenceSource(source);

    // Always use persisted config — no per-request overrides via HTTP
    const defenceConfig: DefenceConfig = { ...DEFAULT_DEFENCE_CONFIG, mode: getDefenceMode() };

    const results = items.map((item: { content: string; title?: string }) => {
      if (!item.content || typeof item.content !== 'string') {
        return { error: 'content (string) is required', allowed: false };
      }
      return runDefencePipeline(
        item.content,
        item.title ?? 'Untitled',
        defenceSource,
        defenceConfig,
        undefined,
        { quarantineSync: { mayBeSent: true, memories: [] } },
      );
    });

    res.json({ results, total: results.length });
  } catch (error) {
    res.status(500).json({ error: (error as Error).message });
  }
}

/**
 * Handler for `POST /api/v1/action-guard`.
 *
 * The cross-runtime Action Guard surface. Hermes is Python; the classifier
 * is Node. This is the evaluateToolCall equivalent of `/api/v1/scan` — tool
 * name + args in, the same decision + signal set the Claude hook and OpenClaw
 * interceptor already share. Content scanning stays on `/api/v1/scan`.
 *
 * The call is judged in a worker thread, with a time limit: see
 * action-guard-workers.ts. The promise settles when the answer has been sent,
 * or when the client is gone.
 */
export function createActionGuardHandler(workers: ActionGuardWorkers) {
  return async (req: Request, res: Response): Promise<void> => {
    try {
      const read = readRequest(req);
      if (read?.fields) {
        // The body was read, but not held: there is nothing to judge.
        const { tool, args, incomplete } = read.fields;
        const refused = incomplete || isLateBlock(tool, args);
        res.json(answerWithoutVerdict({ tool, startedAt: requestStart(req), bytes: read.bytes, refused }));
        return;
      }
      const { tool, args } = req.body ?? {};
      if (!tool || typeof tool !== 'string') {
        res.status(400).json({ error: 'tool (string) is required' });
        return;
      }
      if (args != null && (typeof args !== 'object' || Array.isArray(args))) {
        res.status(400).json({ error: 'args must be an object' });
        return;
      }
      const given = (args ?? {}) as Record<string, unknown>;
      const call = {
        tool,
        args: given,
        startedAt: requestStart(req),
        bytes: read?.bytes ?? Number(req.headers?.['content-length'] ?? 0),
        refused: isLateBlock(tool, given),
      };
      await new Promise<void>((done) => {
        const forget = workers.judge(call, (answer) => {
          // First, so that a failure to send does not leave the request open.
          done();
          res.json(answer);
        });
        res.once?.('close', () => {
          forget();
          done();
        });
      });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  };
}

const actionGuardWorkers = new ActionGuardWorkers();

/** Exported for unit tests. */
export const handleV1ActionGuard = createActionGuardHandler(actionGuardWorkers);

/** Hands a request on only when it carries the session token. */
function requireSessionToken(req: Request, res: Response, next: () => void): void {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    res.status(401).json({ error: 'Unauthorized', code: 'AUTH_REQUIRED' });
    return;
  }
  const token = authHeader.slice(7);
  if (!validateSessionToken(token)) {
    res.status(401).json({ error: 'Invalid token', code: 'AUTH_INVALID' });
    return;
  }
  next();
}

/**
 * Start the visualization API server
 */
export function startVisualizationServer(dbPath?: string): void {
  // Initialize database
  initDatabase(dbPath || DEFAULT_CONFIG.dbPath);

  const app = express();
  // #466 — the dashboard shell keeps express's default error PAGE, but not the
  // stack trace inside it. express hands non-API errors to `finalhandler`, which
  // renders `err.stack` into the page unless the `env` setting reads
  // 'production' — and `env` is the only thing it consults (`opts.env`, which
  // express fills from `app.get('env')` per request; `NODE_ENV` is merely where
  // express reads the initial value, and nothing in this server's startup path
  // sets it). So a real install answered an unauthenticated `POST /` carrying a
  // truncated JSON body with a 400 HTML page containing the absolute install
  // path, the `node_modules` layout and body-parser's internals.
  //
  // One setting rather than a second error handler: a handler would have to
  // re-derive finalhandler's status selection and re-render its page to change
  // only the part that is wrong. Statuses are untouched — the page keeps its
  // code and loses the trace — and express's own error LOG still prints the
  // stack server-side, where the operator and not the caller reads it. Nothing
  // else reads this setting: express's only other uses are that log and the
  // `view cache` default, which is fixed at construction from `NODE_ENV` and
  // moot here because the server registers no views.
  app.set('env', 'production');
  const server = createServer(app);
  // Before every listener of this server, so also before CORS, body parsing,
  // the routes and upgrades.
  installHostCheck(server, allowedHostsFromEnv(), HOST_NOT_ALLOWED_RESPONSE);
  installRequestClock(server);

  // Middleware — CORS restricted to localhost by default
  const allowedOrigins = process.env.CORTEX_CORS_ORIGINS
    ? process.env.CORTEX_CORS_ORIGINS.split(',').map(s => s.trim())
    : ['http://localhost:3030', 'http://localhost:3000', 'http://127.0.0.1:3030', 'http://127.0.0.1:3000'];

  app.use(cors({
    origin: (origin, callback) => {
      // Allow requests with no origin (curl, server-to-server, same-origin)
      if (!origin || allowedOrigins.includes(origin)) {
        callback(null, true);
      } else {
        callback(corsDeniedError(origin));
      }
    },
  }));
  // This route has its own parser, and reads no body without a token.
  app.post('/api/v1/action-guard', requireSessionToken, readActionGuardRequest);
  app.use(express.json());
  // #466 — immediately after the last body parser, so every handler below sees
  // `req.body` as the `{}` express 4 guaranteed rather than express 5's
  // `undefined`. See defaultEmptyBody.
  app.use(defaultEmptyBody);

  // ── Session Auth ────────────────────────────────────────
  // Generate per-session token or honour SHIELDCORTEX_API_TOKEN when set.
  // In memory only; the listen callback writes ~/.shieldcortex/.api-token.
  generateSessionToken();

  // #411 — bind policy evaluated before listen; public bootstrap token endpoint
  // is loopback-only (never on non-loopback network binds).
  const HOST = process.env.SHIELDCORTEX_HOST || '127.0.0.1';
  const bindLoopback = isLoopbackHost(HOST);
  // Auth middleware: require Bearer token on all requests except public paths.
  // #474 — both the prefix test and the exemption run over the normalised path
  // view, and the only method left unauthenticated is the one CORS genuinely
  // needs, so every spelling AND every method express routes to a protected
  // handler is gated.
  const publicPaths = bindLoopback
    ? ['/api/health', '/api/auth/session-token']
    : ['/api/health'];
  app.use((req: Request, res: Response, next) => {
    // Dashboard pages and static assets must load before the client can fetch
    // its API session token. Protect API routes, not the Next.js shell.
    if (!isApiRequestPath(req.path)) {
      return next();
    }
    // CORS preflight, which is OPTIONS and nothing else. `HEAD` was exempt here
    // "for CORS preflight" too, and preflight has never been a HEAD: express
    // routes HEAD to the GET handler, so the handler RAN unauthenticated and
    // Node dropped only the body — leaving a `Content-Length` and a
    // content-derived `ETag` byte-identical to the authenticated GET. 60 of 125
    // routes answered 200 that way, and `HEAD /api/memories?mode=search&query=…`
    // made the store searchable one content-length at a time, including on a
    // non-loopback bind where the token is the only defence because
    // `/api/auth/session-token` is deliberately not registered there (#474).
    if (req.method === 'OPTIONS') {
      return next();
    }
    // Public endpoints that never need auth
    if (isPublicApiPath(req.path, publicPaths)) {
      return next();
    }
    requireSessionToken(req, res, next);
  });

  // ── RESTRICTED content redaction ────────────────────────
  // Deep-redact RESTRICTED (credential-class) memory content from every JSON
  // response — the dashboard is a browser surface, so the secret must never reach
  // the DOM. The row stays visible so the owner can manage it. See the middleware.
  app.use(redactRestrictedResponses);

  // Token handshake — dashboard claims on load (survives page refresh).
  // #411: only registered when bound to loopback. Still refuse if the TCP peer
  // is non-loopback (defence in depth; never trust X-Forwarded-For).
  if (bindLoopback) {
    app.get('/api/auth/session-token', (req: Request, res: Response) => {
      const peer = req.socket.remoteAddress || '';
      if (!isLoopbackHost(peer) && peer !== '::ffff:127.0.0.1') {
        res.status(403).json({ error: 'session-token is loopback-only', code: 'LOOPBACK_ONLY' });
        return;
      }
      const token = getSessionToken();
      if (!token) {
        res.status(500).json({ error: 'No session token available' });
        return;
      }
      res.json({ token });
    });
  }

  // ============================================
  // KILL SWITCH GUARD MIDDLEWARE
  // ============================================

  /**
   * Express middleware that blocks requests when the kill switch is active.
   * Returns 423 Locked with kill switch metadata.
   */
  function requireNotLocked(_req: Request, res: Response, next: (err?: unknown) => void) {
    if (!isKillSwitchActive()) return next();
    const meta = getKillSwitchMeta();
    res.status(423).json({
      error: 'Kill switch active — operation blocked',
      code: 'KILL_SWITCH_ACTIVE',
      killSwitch: meta,
    });
  }

  function classifySqlAction(req: Request): string {
    const query = typeof req.body?.query === 'string' ? req.body.query : '';
    if (!query.trim()) return 'database_migrate';

    // PURGE is application-level (not a real SQL keyword) — keep the regex check.
    if (/\bPURGE\b/i.test(query)) return 'destroy';

    const classification = classifySqlQuery(query);
    if (classification.kind === 'read') return 'run_report';
    if (classification.kind === 'destroy') return 'destroy';
    if (classification.kind === 'write' && classification.operation === 'DELETE') return 'delete';
    return 'database_migrate';
  }

  // ============================================
  // REST API ENDPOINTS
  // ============================================

  // Health check
  app.get('/api/health', (_req: Request, res: Response) => {
    const version = getRunningVersion();
    res.json({ status: 'ok', timestamp: new Date().toISOString(), version });
  });

  // Feature-gated response counters (detect noisy free-tier clients)
  app.get('/api/gated-stats', (_req: Request, res: Response) => {
    const total = Object.values(gatedCounters).reduce((sum, n) => sum + n, 0);
    res.json({ total, byFeature: { ...gatedCounters } });
  });

  registerMemoryRoutes(app, {
    requireNotLocked,
    requireIronDomeAction: createIronDomeRouteGuard,
  });
  registerRecallRoutes(app, requireNotLocked);
  registerXRayRoutes(app, requireNotLocked);
  registerXRayFindingRoutes(app, requireNotLocked);
  registerSystemRoutes(app, {
    broadcast,
    clients,
    requireIronDomeAction: createIronDomeRouteGuard,
  });
  registerDigestRoutes(app);

  // ============================================
  // INSIGHTS ENDPOINTS
  // ============================================

  // (activity and quality routes moved above :id route)

  // ============================================
  // SQL CONSOLE ENDPOINT
  // ============================================

  // Execute SQL query (with safety restrictions)
  app.post('/api/sql', requireNotLocked, createIronDomeRouteGuard({
    action: classifySqlAction,
    channel: 'dashboard',
    sourceIdentifier: 'dashboard:sql-console',
    enforceAmber: true,
  }), (req: Request, res: Response) => {
    try {
      const { query, allowWrite } = req.body;

      if (!query || typeof query !== 'string') {
        return res.status(400).json({ error: 'Query string required' });
      }

      // Classify the query — robust against CTE prefixes that would bypass
      // a naive `startsWith('INSERT'|'UPDATE'|...)` check, e.g.
      //   WITH t AS (SELECT 1) INSERT INTO memories VALUES (...)
      const classification = classifySqlQuery(query);

      // Always block DROP and TRUNCATE (and reject anything we can't classify)
      if (classification.kind === 'destroy') {
        return res.status(403).json({
          error: 'DROP and TRUNCATE operations are blocked for safety',
        });
      }

      if (classification.kind === 'reject') {
        return res.status(400).json({
          error: `Query rejected: ${classification.reason}`,
        });
      }

      // Block writes unless explicitly allowed
      if (classification.kind === 'write' && !allowWrite) {
        return res.status(403).json({
          error: 'Write operations are disabled. Enable allowWrite to execute.',
        });
      }

      const db = getDatabase();
      const startTime = Date.now();

      if (classification.kind === 'read') {
        const rows = db.prepare(query).all() as Record<string, unknown>[];
        const executionTime = Date.now() - startTime;

        // Get column names from first row or empty
        const columns = rows.length > 0 ? Object.keys(rows[0]) : [];

        res.json({
          columns,
          rows,
          rowCount: rows.length,
          executionTime,
        });
      } else {
        // Write operation (allowWrite === true at this point)
        const result = db.prepare(query).run();
        const executionTime = Date.now() - startTime;

        res.json({
          columns: ['changes', 'lastInsertRowid'],
          rows: [{ changes: result.changes, lastInsertRowid: result.lastInsertRowid }],
          rowCount: 1,
          executionTime,
        });
      }
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  registerGraphRoutes(app, requireNotLocked);
  registerSessionRoutes(app, requireNotLocked);

  // ============================================
  // SKILL SCANNER
  // ============================================

  // Scan a skill/instruction file for threats
  app.post('/api/skills/scan', (req: Request, res: Response) => {
    try {
      const { path: filePath, content, format, name, mode } = req.body;

      if (!filePath && !content) {
        return res.status(400).json({ error: 'Either "path" (file path) or "content" (raw content) is required' });
      }

      if (filePath) {
        const resolved = resolve(filePath);
        const home = homedir();
        const allowedPrefixes = [
          process.cwd(),
          join(home, '.claude'),
          join(home, '.openclaw'),
          join(home, '.cursor'),
          join(home, '.windsurf'),
          join(home, '.codex'),
          join(home, '.shieldcortex'),
        ];
        if (!allowedPrefixes.some(prefix => resolved.startsWith(prefix))) {
          return res.status(403).json({ error: 'Path outside allowed directories' });
        }
      }

      let result;
      if (filePath) {
        result = scanSkill(filePath, { mode });
      } else {
        result = scanSkillContent(content, { mode }, format, name);
      }

      res.json(result);
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // Scan all installed skills/hooks across known locations
  app.post('/api/skills/scan-all', (req: Request, res: Response) => {
    try {
      const { dir } = req.body ?? {};
      const files = discoverSkillFiles(dir);
      const trusted = getTrustedSkills();

      const results = files.map((fp) => {
        const r = scanSkill(fp);
        return {
          path: fp,
          safe: r.safe,
          skillName: r.skillName,
          format: r.format,
          riskLevel: r.riskLevel,
          summary: r.summary,
          findings: r.findings,
          scanDurationMs: r.scanDurationMs,
          trusted: trusted.includes(fp),
          ...(r.notScanned && { notScanned: r.notScanned }),
        };
      });

      const threatCount = results.filter((r) => !r.safe && !r.trusted).length;
      const scannedAt = new Date().toISOString();

      res.json({
        files: results,
        totalScanned: results.filter((r) => !r.notScanned).length,
        threatCount,
        scannedAt,
      });

      // Fire-and-forget: sync results to cloud
      const cloudConfig = getCloudConfig();
      if (cloudConfig.cloudEnabled && cloudConfig.cloudApiKey) {
        const payload = {
          files: results.map((r) => ({
            file_path: r.path,
            skill_name: r.skillName,
            format: r.format,
            risk_level: r.riskLevel,
            safe: r.safe,
            summary: r.summary,
            findings: r.findings,
            scan_duration_ms: r.scanDurationMs,
            trusted: r.trusted,
          })),
          device_id: getDeviceId(),
          device_name: getDeviceName(),
          platform: process.platform,
          scanned_at: scannedAt,
        };

        fetch(`${cloudConfig.cloudBaseUrl}/v1/skills/ingest`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${cloudConfig.cloudApiKey}`,
          },
          body: JSON.stringify(payload),
          signal: AbortSignal.timeout(15_000),
        }).catch(() => {});
      }
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // Trust a skill file
  app.post('/api/skills/trust', createIronDomeRouteGuard({
    action: 'modify_config',
    channel: 'dashboard',
    sourceIdentifier: 'dashboard:skill-trust',
    enforceAmber: true,
  }), (req: Request, res: Response) => {
    try {
      const { path: filePath } = req.body;
      if (!filePath || typeof filePath !== 'string') {
        return res.status(400).json({ error: '"path" is required' });
      }
      addTrustedSkill(filePath);
      res.json({ trusted: true, path: filePath });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // Untrust a skill file
  app.delete('/api/skills/trust', createIronDomeRouteGuard({
    action: 'modify_config',
    channel: 'dashboard',
    sourceIdentifier: 'dashboard:skill-untrust',
    enforceAmber: true,
  }), (req: Request, res: Response) => {
    try {
      const { path: filePath } = req.body;
      if (!filePath || typeof filePath !== 'string') {
        return res.status(400).json({ error: '"path" is required' });
      }
      removeTrustedSkill(filePath);
      res.json({ trusted: false, path: filePath });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // Delete a skill file (security: only allows known skill locations)
  app.delete('/api/skills/file', createIronDomeRouteGuard({
    action: 'delete_file',
    channel: 'dashboard',
    sourceIdentifier: 'dashboard:skill-delete',
  }), (req: Request, res: Response) => {
    try {
      const { path: filePath } = req.body;
      if (!filePath || typeof filePath !== 'string') {
        return res.status(400).json({ error: '"path" is required' });
      }

      // Security: only allow deletion of files in known skill directories
      const home = homedir();
      const allowedPrefixes = [
        `${home}/.claude/`,
        `${home}/.openclaw/`,
      ];
      const allowedFiles = [
        '.cursorrules', '.windsurfrules', '.clinerules',
        'CLAUDE.md', 'copilot-instructions.md',
        '.aider.conf.yml',
      ];
      const isAllowed = allowedPrefixes.some(p => filePath.startsWith(p))
        || allowedFiles.some(f => filePath.endsWith(`/${f}`));

      if (!isAllowed) {
        return res.status(403).json({ error: 'Path is not in a known skill directory' });
      }

      if (!existsSync(filePath)) {
        return res.status(404).json({ error: 'File not found' });
      }

      // Check cloud connection is required for deletion
      const cloudConfig = getCloudConfig();
      if (!cloudConfig.cloudEnabled || !cloudConfig.cloudApiKey) {
        return res.status(403).json({ error: 'Cloud connection required for skill removal', requiresCloud: true });
      }

      unlinkSync(filePath);
      // Also remove from trusted list if present
      removeTrustedSkill(filePath);
      res.json({ deleted: true, path: filePath });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // ============================================
  // IRON DOME (Behaviour Protection)
  // ============================================

  app.get('/api/iron-dome/status', (_req: Request, res: Response) => {
    try {
      const status = getIronDomeStatus();
      res.json(status);
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  app.post('/api/iron-dome/activate', (req: Request, res: Response) => {
    try {
      const { profile } = req.body;
      const validProfiles: IronDomeProfile[] = ['school', 'enterprise', 'personal', 'paranoid'];
      if (profile && !validProfiles.includes(profile)) {
        return res.status(400).json({ error: `Invalid profile. Must be one of: ${validProfiles.join(', ')}` });
      }
      const config = activateIronDome(profile);
      res.json({ success: true, config });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  app.post('/api/iron-dome/deactivate', (_req: Request, res: Response) => {
    try {
      deactivateIronDome();
      res.json({ success: true });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  app.post('/api/iron-dome/config', (req: Request, res: Response) => {
    try {
      const { killPhrase, trustedChannels } = req.body ?? {};

      if (killPhrase !== undefined) {
        if (typeof killPhrase !== 'string' || killPhrase.trim().length < 3 || killPhrase.trim().length > 80) {
          return res.status(400).json({ error: 'killPhrase must be a string between 3 and 80 characters' });
        }
      }

      if (trustedChannels !== undefined) {
        if (!Array.isArray(trustedChannels) || trustedChannels.some((value) => typeof value !== 'string')) {
          return res.status(400).json({ error: 'trustedChannels must be an array of strings' });
        }
      }

      const config = updateIronDomeConfig({
        ...(killPhrase !== undefined ? { killPhrase } : {}),
        ...(trustedChannels !== undefined ? { trustedChannels } : {}),
      });

      res.json({ success: true, config });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // Emergency Stop — activates kill switch, blocks ALL agent operations
  app.post('/api/iron-dome/emergency-stop', (_req: Request, res: Response) => {
    try {
      activateKillSwitch({ source: 'manual' });
      res.json({
        stopped: true,
        killSwitchActive: true,
        message: 'Kill switch activated. All agent operations blocked. Iron Dome remains active. Investigate before resuming.',
      });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // Resume agent operations after investigation (requires reason)
  app.post('/api/iron-dome/resume', (req: Request, res: Response) => {
    try {
      const reason = req.body?.reason || 'Resumed via dashboard';
      deactivateKillSwitch(reason);
      res.json({
        resumed: true,
        killSwitchActive: false,
        message: 'Kill switch deactivated. Agent operations resumed. Iron Dome continues protecting.',
      });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  app.post('/api/iron-dome/scan', (req: Request, res: Response) => {
    try {
      const { text } = req.body;
      if (!text || typeof text !== 'string') {
        return res.status(400).json({ error: 'text (string) is required' });
      }
      const result = scanForInjection(text);
      res.json(result);
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  app.get('/api/iron-dome/audit', (req: Request, res: Response) => {
    try {
      const limit = parseInt(req.query.limit as string, 10) || 50;
      const logs = queryAgentOperations('iron-dome', { limit });
      res.json({ logs, total: logs.length });
    } catch (error) {
      res.status(500).json({ error: (error as Error).message });
    }
  });

  // ============================================
  // BRAIN WORKER (Phase 4)
  // ============================================

  // ── Defence API v1 ──────────────────────────────────────────

  app.post('/api/v1/scan', handleV1Scan);
  app.post('/api/v1/scan/batch', handleV1ScanBatch);
  app.post('/api/v1/action-guard', handleV1ActionGuard);

  const brainWorker = new BrainWorker();
  registerIncidentRoutes(app);
  registerAdminRoutes(app, {
    brainWorker,
    requireNotLocked,
    requireProFeature,
    requireIronDomeAction: createIronDomeRouteGuard,
  });

  // Catch-all for unmatched API routes — return JSON instead of Express HTML 404
  app.all(API_CATCH_ALL_PATH, (_req: Request, res: Response) => {
    res.status(404).json({ error: 'Not found' });
  });

  // #466 — and the same for an unmatched ERROR: JSON instead of express's HTML
  // stack-trace page, which leaked absolute filesystem paths. Last registration,
  // because express dispatches error middleware in registration order and this
  // one has to be reachable from every route above. See apiJsonErrorHandler.
  app.use(apiJsonErrorHandler);

  // ============================================
  // WEBSOCKET SERVER
  // ============================================

  const wss = new WebSocketServer({ server, path: '/ws/events', maxPayload: WS_MAX_PAYLOAD });

  // Ping/pong heartbeat — terminates dead sockets. Cleared on wss close.
  const wsHeartbeatInterval = setupWebSocketHeartbeat(wss);

  wss.on('connection', (ws: HeartbeatSocket, req) => {
    // The one error handler of this connection. It comes first, so it is there
    // whichever way this function is left.
    let accepted = false;
    ws.on('error', (error) => {
      if (!accepted) {
        try { ws.terminate(); } catch { /* already closed */ }
        return;
      }
      console.error('[WS] Error:', error);
      clients.delete(ws);
      try { ws.close(); } catch { /* already closing */ }
    });

    // Validate auth token from query string: ws://localhost:3001/ws/events?token=<token>
    const url = new URL(req.url ?? '', 'http://localhost');
    const token = url.searchParams.get('token');
    if (!token || !validateSessionToken(token)) {
      ws.close(4401, 'Unauthorized');
      return;
    }

    // Connection cap — this is a localhost dashboard, so a tight ceiling is
    // fine. Reject (rather than queue) once we're at capacity.
    if (clients.size >= WS_MAX_CONNECTIONS) {
      console.warn(`[WS] Connection cap (${WS_MAX_CONNECTIONS}) reached — rejecting new client.`);
      ws.close(4429, 'Too many connections');
      return;
    }

    // Mark alive for the heartbeat and refresh on every pong.
    ws.isAlive = true;
    ws.on('pong', () => { ws.isAlive = true; });

    clients.add(ws);
    accepted = true;
    console.log(`[WS] Client connected. Total: ${clients.size}`);

    // Send initial state. The WS feed renders in the same browser surface as the
    // REST API but does not pass through the res.json interceptor, so redact
    // RESTRICTED content here explicitly.
    const stats = getMemoryStats();
    const memories = redactRestrictedForDisplay(getRecentMemories(100));
    const memoriesWithDecay = memories.map(m => ({
      ...m,
      decayedScore: calculateDecayedScore(m),
    }));

    try {
      ws.send(JSON.stringify({
        type: 'initial_state',
        timestamp: new Date().toISOString(),
        data: {
          stats,
          memories: memoriesWithDecay,
        },
      }));
    } catch (e) {
      console.error('[shieldcortex] Failed to send initial state:', e);
    }

    ws.on('close', () => {
      clients.delete(ws);
      console.log(`[WS] Client disconnected. Total: ${clients.size}`);
    });
  });

  // Broadcast events to all connected clients. memory_created/updated/accessed
  // events carry the full memory in `data.memory`, so redact RESTRICTED content
  // before it leaves over the WS (mirrors the REST response interceptor).
  function broadcast(event: MemoryEvent): void {
    const message = JSON.stringify(deepRedactRestrictedContent(event));
    for (const client of clients) {
      try {
        if (client.readyState === WebSocket.OPEN) {
          client.send(message);
        }
      } catch (e) {
        console.error('[shieldcortex] Broadcast failed for client:', e);
        clients.delete(client);
        try { client.close(); } catch { /* already closing */ }
      }
    }
  }

  // Subscribe to memory events
  memoryEvents.onMemoryEvent((event) => {
    broadcast(event);
  });

  // Decay tick - update clients with decay changes every 30 seconds
  let decayTickCount = 0;
  const decayTickInterval = setInterval(() => {
    const db = getDatabase();
    const rawRows = db.prepare(
      'SELECT * FROM memories ORDER BY last_accessed DESC LIMIT 200'
    ).all() as Record<string, unknown>[];

    // Convert raw DB rows to Memory objects (snake_case -> camelCase)
    const memories = rawRows.map(rowToMemory);

    const updates: Array<{ memoryId: number; oldScore: number; newScore: number }> = [];

    for (const memory of memories) {
      const newScore = calculateDecayedScore(memory);
      // Only include memories that have decayed significantly since last update
      // Compare to decayedScore (not salience) to detect actual changes
      if (Math.abs(newScore - memory.decayedScore) > 0.01) {
        updates.push({
          memoryId: memory.id,
          oldScore: memory.decayedScore,
          newScore,
        });
      }
    }

    if (updates.length > 0) {
      emitDecayTick(updates);
    }

    // Persist decay scores and checkpoint WAL every 5 minutes (10 ticks)
    decayTickCount++;
    if (decayTickCount >= 10) {
      decayTickCount = 0;
      try {
        updateDecayScores();
        // Checkpoint WAL to prevent file bloat and reduce contention
        const checkpoint = checkpointWal();
        if (checkpoint.walPages > 0) {
          console.log(`[WAL] Checkpointed ${checkpoint.checkpointed}/${checkpoint.walPages} pages`);
        }
      } catch (error) {
        console.error('[Maintenance] Failed to persist decay scores or checkpoint:', error);
      }
    }
  }, 30000);

  // ============================================
  // CROSS-PROCESS EVENT POLLING (IPC)
  // ============================================

  // Poll database for events from MCP process every 500ms
  const eventPollInterval = setInterval(() => {
    try {
      const events = getUnprocessedEvents(50);
      if (events.length > 0) {
        const ids: number[] = [];
        for (const event of events) {
          broadcast({ type: event.type, data: event.data, timestamp: event.timestamp });
          ids.push(event.id);
        }
        markEventsProcessed(ids);
        console.log(`[Events] Processed ${events.length} cross-process events`);
      }
    } catch (error) {
      // Don't spam logs on transient errors
      if (Math.random() < 0.1) {
        console.error('[Events] Event polling error:', error);
      }
    }
  }, 500);

  // Cleanup old processed events every hour
  const cleanupInterval = setInterval(() => {
    try {
      cleanupOldEvents();
    } catch (error) {
      console.error('[Events] Cleanup error:', error);
    }
  }, 60 * 60 * 1000);

  // Poll for X-Ray watch detections every 3 seconds and broadcast to WebSocket clients
  const xrayDetectionInterval = setInterval(() => {
    const events = readAndClearDetectionEvents();
    for (const event of events) {
      broadcast({
        type: 'xray_detection',
        timestamp: (event.timestamp as string) || new Date().toISOString(),
        data: event,
      });
    }
  }, 3000);

  // ============================================
  // START SERVER
  // ============================================

  // Start brain worker before starting server
  brainWorker.start();

  // Graceful shutdown handler
  function gracefulShutdown(signal: string) {
    console.log(`\n[Server] Received ${signal}, shutting down gracefully...`);

    // Clean up session token file
    cleanupSessionToken();

    // Stop the brain worker
    brainWorker.stop();

    // Stop the Action Guard workers; a call that is still open gets its answer
    actionGuardWorkers.stop();

    // Clear polling intervals
    clearInterval(decayTickInterval);
    clearInterval(eventPollInterval);
    clearInterval(cleanupInterval);
    clearInterval(xrayDetectionInterval);
    clearInterval(wsHeartbeatInterval);

    // Close WebSocket connections
    for (const client of clients) {
      client.close();
    }
    clients.clear();

    // Close the HTTP server
    server.close(() => {
      console.log('[Server] HTTP server closed');

      // Checkpoint WAL before exit
      try {
        checkpointWal();
        console.log('[Server] WAL checkpointed');
      } catch (e) {
        console.error('[Server] Failed to checkpoint WAL:', e);
      }

      process.exit(0);
    });

    // Force exit after 10 seconds
    setTimeout(() => {
      console.error('[Server] Forced exit after timeout');
      process.exit(1);
    }, 10000);
  }

  process.on('SIGTERM', () => gracefulShutdown('SIGTERM'));
  process.on('SIGINT', () => gracefulShutdown('SIGINT'));

  // Stop worker and clean up when the server can't start
  function exitAfterFailedStart(): never {
    brainWorker.stop();
    clearInterval(eventPollInterval);
    clearInterval(cleanupInterval);
    process.exit(1);
  }

  // Handle port-in-use and other listen errors gracefully
  server.on('error', (err: NodeJS.ErrnoException) => {
    if (err.code === 'EADDRINUSE') {
      console.error(`\n[ShieldCortex] Port ${PORT} is already in use.`);
      console.error(`Another ShieldCortex instance may be running.\n`);
      console.error(`  To fix:`);
      console.error(`    1. Kill the existing process: lsof -ti :${PORT} | xargs kill`);
      console.error(`    2. Or choose a different port: PORT=3002 shieldcortex --mode api\n`);
    } else {
      console.error(`[ShieldCortex] Server error: ${err.message}`);
    }
    exitAfterFailedStart();
  });

  // HOST resolved earlier for public-path policy (#411)
  const bindDecision = evaluateBindPolicy({
    host: HOST,
    allowNonLoopback: process.env[NON_LOOPBACK_ALLOW_ENV] === '1',
    apiToken: getSessionToken(),
  });
  for (const line of formatBindPolicyDiagnostic(HOST, bindDecision)) {
    if (bindDecision.ok) console.log(line);
    else console.error(line);
  }
  if (!bindDecision.ok) {
    exitAfterFailedStart(); // the token file isn't written yet, so there is none to remove
  }

  // Before the first request, so that it does not wait for them.
  actionGuardWorkers.start();

  server.listen(Number(PORT), HOST, () => {
    // First of all, now that the port is this server's.
    try {
      writeSessionTokenFile();
    } catch (err) {
      const problem = `the token file ${TOKEN_FILE} (${(err as NodeJS.ErrnoException).code ?? 'unknown error'})`;
      if (envApiToken()) {
        console.warn(`[ShieldCortex] Could not write ${problem}. The server goes on with the token set in SHIELDCORTEX_API_TOKEN.`);
      } else {
        console.error(`[ShieldCortex] Could not start: failed to write ${problem}.`);
        exitAfterFailedStart();
      }
    }
    console.log(`
╔══════════════════════════════════════════════════════════════╗
║             🧠 ShieldCortex API Server                       ║
╠══════════════════════════════════════════════════════════════╣
║  REST API:    http://localhost:${PORT}/api                        ║
║  WebSocket:   ws://localhost:${PORT}/ws/events                    ║
║                                                              ║
║  Endpoints:                                                  ║
║    GET  /api/health         - Health check                   ║
║    GET  /api/memories       - List memories                  ║
║    GET  /api/memories/:id   - Get memory                     ║
║    POST /api/memories       - Create memory                  ║
║    DEL  /api/memories/:id   - Delete memory                  ║
║    POST /api/memories/:id/access - Reinforce memory          ║
║    GET  /api/stats          - Memory statistics              ║
║    GET  /api/links          - Memory relationships           ║
║    POST /api/consolidate    - Trigger consolidation          ║
║    GET  /api/context        - Context summary                ║
║    GET  /api/suggestions    - Search autocomplete            ║
║                                                              ║
║  Control:                                                    ║
║    GET  /api/control/status - Get pause state & uptime       ║
║    POST /api/control/pause  - Pause memory creation          ║
║    POST /api/control/resume - Resume memory creation         ║
║                                                              ║
║  Defence API:                                                ║
║    POST /api/v1/scan             - Scan content              ║
║    POST /api/v1/scan/batch       - Batch scan                ║
║    POST /api/v1/action-guard     - Evaluate a tool call      ║
║    GET  /api/v1/audit            - Query audit logs          ║
║    GET  /api/v1/audit/stats      - Audit statistics          ║
║    GET  /api/v1/quarantine       - List quarantined items    ║
║    POST /api/v1/quarantine/:id/approve - Approve item        ║
║    POST /api/v1/quarantine/:id/reject  - Reject item         ║
║                                                              ║
║  Brain Worker:                                               ║
║    GET  /api/worker/status       - Worker status             ║
║    POST /api/worker/trigger-light  - Trigger light tick      ║
║    POST /api/worker/trigger-medium - Trigger medium tick     ║
╚══════════════════════════════════════════════════════════════╝
    `);
  });
}
