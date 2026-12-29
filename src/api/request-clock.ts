/**
 * When a request started, for a time limit that also counts the reading.
 *
 * Node hands a request over when its headers are in. For the first request of a
 * connection the clock starts earlier: at the last moment at which no connection
 * was waiting to be accepted, because the wait before that counts too. There is
 * a cap on how far before the headers that can be: a connection may be opened
 * early and stay idle. Only the server's own turns and accepts move the start, never a value
 * that a request carries.
 */
import type { IncomingMessage, Server } from 'http';
import type { Socket } from 'net';

// The headers come after the accept, so this also limits the time before the accept.
const MAX_BEFORE_HEADERS_MS = 2_000;
const LOOK_EVERY_MS = 50;

const waitingSince = new WeakMap<Socket, number>();
const startedAt = new WeakMap<IncomingMessage, number>();

/** Put the clock in front of a server, before its request listeners. */
export function installRequestClock(server: Server): void {
  let noneWaitingAt = performance.now();
  let accepted = false;
  // A turn of the event loop runs its timers, then accepts, then runs setImmediate.
  // The server may accept one connection in each turn, so only a turn without any
  // shows that none was waiting when it began.
  const look = (): void => {
    const turn = performance.now();
    accepted = false;
    setImmediate(() => {
      if (!accepted) noneWaitingAt = turn;
    });
  };
  let timer: NodeJS.Timeout | undefined;
  server.on('listening', () => {
    timer = setInterval(look, LOOK_EVERY_MS).unref();
  });
  server.on('close', () => clearInterval(timer));
  server.on('connection', (socket: Socket) => {
    accepted = true;
    waitingSince.set(socket, noneWaitingAt);
  });
  server.prependListener('request', (req: IncomingMessage) => {
    const now = performance.now();
    const since = waitingSince.get(req.socket);
    // Only the first request of a connection has it.
    waitingSince.delete(req.socket);
    startedAt.set(req, since === undefined ? now : Math.max(since, now - MAX_BEFORE_HEADERS_MS));
  });
}

/** The start of a request on the `performance.now()` clock; now for one the clock has not seen. */
export function requestStart(req: IncomingMessage): number {
  return startedAt.get(req) ?? performance.now();
}
