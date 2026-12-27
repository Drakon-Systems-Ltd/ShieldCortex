/**
 * Which host names the local dashboard answers under.
 *
 * Shared by the API server and the page server, so both give the same answer.
 * The page server loads it before Next.js starts: keep it small, and import
 * nothing here that opens the database.
 */

import type { IncomingMessage, Server, ServerResponse } from 'http';
import type { Duplex } from 'stream';
import { isLoopbackHost } from './bind-policy.js';

export const ALLOWED_HOSTS_ENV = 'SHIELDCORTEX_ALLOWED_HOSTS';

const LOCAL_HOST_NAMES = ['localhost', '127.0.0.1', '[::1]'];

/** Fixed text: it never contains the name that was sent. */
export const HOST_NOT_ALLOWED_MESSAGE =
  `This host name is not allowed. To allow it, add it to ${ALLOWED_HOSTS_ENV} and restart.`;

/** What the start log says about a list that cannot be read. It never repeats an entry. */
export const ALLOWED_HOSTS_INVALID_MESSAGE =
  `[ShieldCortex] ${ALLOWED_HOSTS_ENV} has an entry that is not a plain host name, so the whole list is ignored. ` +
  'Use exact names separated by commas, without a scheme, port, path or wildcard.';

/**
 * A host name in lower case, or null when the text is not one.
 *
 * Deliberately not `new URL()`: that rewrites other spellings of an address
 * (`127.1`, `2130706433`) to `127.0.0.1`, and the comparison has to see what
 * was really sent.
 */
function parseHostName(text: string): string | null {
  if (text === '[::1]') return text;
  if (text.length > 253) return null;
  for (const label of text.split('.')) {
    if (!/^[A-Za-z0-9_-]{1,63}$/.test(label) || label.startsWith('-') || label.endsWith('-')) return null;
  }
  return text.toLowerCase();
}

/** The host name of a `Host` value, without its port, or null when it is malformed. */
export function parseHostHeader(value: string): string | null {
  const parts = /^(\[::1\]|[^:[\]]+)(?::[0-9]{1,5})?$/.exec(value);
  return parts ? parseHostName(parts[1]!) : null;
}

/**
 * True when the request has exactly one `Host` line and it names an allowed host.
 *
 * Read from `rawHeaders`: Node keeps only the first `Host` line in `headers`,
 * so a second one is invisible there.
 */
export function isHostAllowed(rawHeaders: readonly string[], allowed: ReadonlySet<string>): boolean {
  let host: string | undefined;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i]!.toLowerCase() !== 'host') continue;
    if (host !== undefined) return false;
    host = rawHeaders[i + 1] ?? '';
  }
  if (host === undefined) return false;
  const name = parseHostHeader(host);
  return name !== null && allowed.has(name);
}

/**
 * The allowed names: the three local ones, plus the exact names in
 * SHIELDCORTEX_ALLOWED_HOSTS. One entry that is not a plain host name makes the
 * whole list empty (`valid: false`).
 */
export function readAllowedHosts(setting: string | undefined): { names: ReadonlySet<string>; valid: boolean } {
  const local = new Set(LOCAL_HOST_NAMES);
  if (setting === undefined || setting.trim() === '') return { names: local, valid: true };
  const extra: string[] = [];
  for (const entry of setting.split(',')) {
    const name = parseHostName(entry.trim());
    if (name === null) return { names: local, valid: false };
    extra.push(name);
  }
  return { names: new Set([...local, ...extra]), valid: true };
}

/** `readAllowedHosts` for a server start: says so in the log when the list is ignored. */
export function allowedHostsFromEnv(): ReadonlySet<string> {
  const { names, valid } = readAllowedHosts(process.env[ALLOWED_HOSTS_ENV]);
  if (!valid) console.error(ALLOWED_HOSTS_INVALID_MESSAGE);
  return names;
}

export interface HostRefusal {
  contentType: string;
  body: string;
}

function refuseRequest(res: ServerResponse, refusal: HostRefusal): void {
  res.writeHead(403, {
    'Content-Type': refusal.contentType,
    'Content-Length': Buffer.byteLength(refusal.body),
    Connection: 'close',
  });
  res.end(refusal.body);
}

function refuseUpgrade(socket: Duplex, refusal: HostRefusal): void {
  // Node hands an upgraded socket over without an error handler.
  socket.on('error', () => socket.destroy());
  socket.once('finish', () => socket.destroy());
  socket.end(
    'HTTP/1.1 403 Forbidden\r\n' +
      `Content-Type: ${refusal.contentType}\r\n` +
      `Content-Length: ${Buffer.byteLength(refusal.body)}\r\n` +
      'Connection: close\r\n\r\n' +
      refusal.body,
  );
}

/**
 * Put the check in front of an HTTP server, before any of its listeners.
 *
 * `target` is one server, or `http.Server.prototype` for every server of the
 * process. It works on the events rather than on a request handler because an
 * upgrade never reaches a request handler.
 *
 * Whether it applies is decided by the address the server really listens on:
 * a server on a network address is left alone. As long as no such address is
 * known, the check applies.
 */
export function installHostCheck(target: Server, allowed: ReadonlySet<string>, refusal: HostRefusal): void {
  const emit = target.emit as (this: Server, event: string | symbol, ...args: unknown[]) => boolean;
  const onNetworkAddress = new WeakSet<Server>();

  target.emit = function (this: Server, event: string | symbol, ...args: unknown[]): boolean {
    if (event === 'listening') {
      const address = this.address();
      if (address !== null && typeof address === 'object' && !isLoopbackHost(address.address)) {
        onNetworkAddress.add(this);
      } else {
        onNetworkAddress.delete(this);
      }
    } else if (!onNetworkAddress.has(this)) {
      switch (event) {
        case 'request':
        case 'checkContinue':
        case 'checkExpectation':
          if (!isHostAllowed((args[0] as IncomingMessage).rawHeaders, allowed)) {
            refuseRequest(args[1] as ServerResponse, refusal);
            return true;
          }
          break;
        case 'upgrade':
        case 'connect':
          if (!isHostAllowed((args[0] as IncomingMessage).rawHeaders, allowed)) {
            refuseUpgrade(args[1] as Duplex, refusal);
            return true;
          }
          break;
      }
    }
    return emit.call(this, event, ...args);
  } as Server['emit'];
}
