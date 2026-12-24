/**
 * Test-only preload for a child server: no socket may leave loopback.
 *
 * Every TCP client in Node (http, tls, fetch) connects through
 * `net.Socket.prototype.connect`, so that is the one place to look. A refused
 * host is appended to the file named by `LOOPBACK_ONLY_LOG` and the socket
 * fails; a test then expects that file to stay empty.
 */
import { appendFileSync } from 'node:fs';
import net from 'node:net';

const LOOPBACK = new Set(['127.0.0.1', '::1', 'localhost']);
const connect = net.Socket.prototype.connect;

net.Socket.prototype.connect = function loopbackOnlyConnect(...args) {
  const first = Array.isArray(args[0]) ? args[0][0] : args[0];
  const options = first !== null && typeof first === 'object'
    ? first
    : { host: typeof args[1] === 'string' ? args[1] : undefined };
  const host = options.host ?? 'localhost';
  if (!options.path && !LOOPBACK.has(host)) {
    appendFileSync(process.env.LOOPBACK_ONLY_LOG, `${host}\n`);
    process.nextTick(() => this.destroy(new Error('refused: not loopback')));
    return this;
  }
  return connect.apply(this, args);
};
