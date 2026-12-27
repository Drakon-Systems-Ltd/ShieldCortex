/**
 * Loaded into the dashboard page server with `node --import`, before Next.js.
 *
 * Next.js creates its own HTTP server, and answers redirects and static files
 * before any code of the dashboard runs. So the host name check goes in front
 * of every HTTP server of that process. If this file cannot be loaded, Node
 * stops and the page server does not start.
 */

import http from 'http';
import { allowedHostsFromEnv, HOST_NOT_ALLOWED_MESSAGE, installHostCheck } from './host-check.js';

installHostCheck(http.Server.prototype, allowedHostsFromEnv(), {
  contentType: 'text/plain; charset=utf-8',
  body: HOST_NOT_ALLOWED_MESSAGE,
});
