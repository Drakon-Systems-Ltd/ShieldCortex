/**
 * Per-Session API Auth Token
 *
 * Generates a random token in memory on server start, writes it to
 * ~/.shieldcortex/.api-token (0600 permissions) once the server has its port,
 * and validates incoming requests against it. The file is for other programs:
 * this server never reads its token from there. Its shutdown path removes the
 * file if it still holds this server's token.
 */

import { randomBytes, timingSafeEqual } from 'crypto';
import { mkdirSecure } from '../setup/state-permissions.js';
import { readFileSync, writeFileSync, unlinkSync, chmodSync, statSync } from 'fs';
import { join } from 'path';
import { homedir } from 'os';

const CONFIG_DIR = join(homedir(), '.shieldcortex');
export const TOKEN_FILE = join(CONFIG_DIR, '.api-token');

// The token of this server, from its start until cleanupSessionToken().
let ownToken: string | null = null;

/** Operator-configured long-lived token (non-loopback / automation). */
export function envApiToken(): string | null {
  const v = (process.env.SHIELDCORTEX_API_TOKEN || '').trim();
  return v.length > 0 ? v : null;
}

/**
 * Set the token of this server, in memory only, and return it.
 * Called once on server start. The operator env token wins when it is set.
 * The value is never logged.
 */
export function generateSessionToken(): string {
  ownToken = envApiToken() ?? randomBytes(32).toString('hex');
  return ownToken;
}

/**
 * Write this server's token to the token file. Called once the server has its
 * port. Throws the system's error when the file can't be written.
 */
export function writeSessionTokenFile(): void {
  if (!ownToken) return; // cleanupSessionToken() came first
  mkdirSecure(CONFIG_DIR);
  writeFileSync(TOKEN_FILE, ownToken, { mode: 0o600 });
  try {
    chmodSync(TOKEN_FILE, 0o600);
  } catch {
    // Best-effort on platforms that don't support chmod
  }
}

/**
 * The token this server accepts: its own, or the operator env token.
 */
export function getSessionToken(): string | null {
  return ownToken ?? envApiToken();
}

/**
 * Validate a token using constant-time comparison.
 */
export function validateSessionToken(token: string): boolean {
  const expected = getSessionToken();
  if (!expected) return false;
  try {
    const a = Buffer.from(token, 'utf-8');
    const b = Buffer.from(expected, 'utf-8');
    if (a.length !== b.length) return false;
    return timingSafeEqual(a, b);
  } catch {
    return false;
  }
}

/**
 * For the shutdown path: forget the token, and delete the token file if it
 * still holds it. A file that is different or unreadable stays.
 */
export function cleanupSessionToken(): void {
  const own = ownToken;
  ownToken = null;
  try {
    if (!own) return;
    const file = statSync(TOKEN_FILE);
    // Reads nothing else than a file of that length: reading a pipe could wait.
    if (file.isFile() && file.size === Buffer.byteLength(own) && readFileSync(TOKEN_FILE, 'utf-8') === own) {
      unlinkSync(TOKEN_FILE);
    }
  } catch { /* ignore */ }
}
