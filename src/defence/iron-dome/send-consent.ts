/**
 * Iron Dome — send-consent check for the "post-unrequested" family.
 *
 * AUDIT-ONLY, per ADR-002 v3 §3.4 ("taint ships as an audit flag first";
 * refs #556, #1005 item 7). This module GATES NOTHING:
 * - it never holds, denies, drops or rewrites a send;
 * - it is not wired into any dispatch / tool-call / before_tool_call path;
 * - it changes no posture, config or default.
 * Its only output is a flag a caller MAY record on an audit row
 * (`IronDomeAuditEvent.sendConsentFlag` → `threat_indicators`), additively,
 * leaving `allowed` / `firewall_result` exactly as the caller decided them.
 * Promoting `send-unattested` to a HOLD is a later owner decision, taken on
 * measured numbers from this flag — not something this module may do.
 *
 * Authority rule (ADR-002 §2.1–2.2): declaration is input, attestation is
 * authority. Only a permission the HOST supplied (`attestedBy: 'host'`) counts.
 * A permission declared by content, the model or the caller — or one whose
 * identity carries the unattested ownership stamp (`unattested>`, see
 * ../trust/attestation-stamp.ts) — is not consent, whatever it says.
 *
 * The attestation collection is the trust boundary: it must come from a
 * trusted host channel and never be filled from content. An own
 * `attestedBy: 'host'` field asserts provenance; it does not authenticate it.
 *
 * Matching contract: destination AND action must both match exactly. A
 * destination is normalised once, then compared as a string:
 * - Leading/trailing C0 control characters and spaces (U+0000-U+0020) are
 *   trimmed — exactly what a WHATWG URL parser trims. Nothing else is trimmed.
 * - A special-scheme URL (http, https, ws, wss, ftp, file — scheme matched
 *   case-insensitively): only http/https/ws/wss are supported, and only as
 *   `scheme://host[:port]` followed by nothing or by `/`, `?` or `#`. The host
 *   is dot-separated [A-Za-z0-9-] labels (no empty label, at most one trailing
 *   dot, at most 253 characters without it); the port is 1-65535 with no
 *   leading zero. Only the scheme and the host are lowercased; the rest is
 *   kept byte-for-byte. Any other special-scheme shape (ftp, file, userinfo,
 *   backslash, brackets, `https:x`, a bad host or port) is unmatchable.
 * - Every other string (no scheme, or a non-special scheme such as `foo:`,
 *   `mailto:`, `slack:`) is compared exactly, with no case folding at all.
 * Default ports, IPv4 spellings and a trailing dot are not folded; that only
 * narrows matching. No wildcard, no prefix match, no same-host-other-path
 * match, no path/query/fragment rewriting. Actions are compared exactly.
 *
 * Input boundary: every field is read as an own data property via its
 * descriptor; an accessor (getter/setter) or an inherited value makes the
 * record unusable, and no getter is ever invoked. List entries are read the
 * same way (a hole or inherited slot is unusable). Proxy objects (intent, list
 * or entry) are refused before any property access, so no trap runs.
 *
 * Pure: no I/O, no clock, never runs caller code, never throws — malformed or
 * refused input is "not consented" and flagged.
 */

import { types } from 'node:util';

import { isUnattestedIdentifier, isUnattestedSourceKey } from '../trust/attestation-stamp.js';

/** The one flag this slice emits. */
export type SendConsentFlag = 'send-unattested';

export const SEND_UNATTESTED: SendConsentFlag = 'send-unattested';

/** What the agent intends to send, and where. */
export interface SendIntent {
  destination: string;
  action: string;
}

/**
 * A send permission supplied by the HOST (operator configuration, the host's
 * own approval channel) — never by content or the model.
 *
 * `attestedBy` must be the literal `'host'`; anything else does not count.
 * `identity`, when present, is the identity the permission was resolved for,
 * as a bare identifier or a `type:identifier` key. An identity carrying the
 * `unattested>` stamp in either form does not count either.
 */
export interface HostSendAttestation {
  destination: string;
  action: string;
  attestedBy: 'host';
  identity?: string;
}

export interface SendConsentResult {
  consented: boolean;
  flag: SendConsentFlag | null;
  reason: string;
}

/** Leading/trailing C0 control or space: exactly what WHATWG URL parsing trims. */
const C0_OR_SPACE_EDGES = /^[\u0000-\u0020]+|[\u0000-\u0020]+$/g;

/** A leading URL scheme, as WHATWG defines its characters. */
const SCHEME = /^([A-Za-z][A-Za-z0-9+.-]*):/;

/** WHATWG special schemes, and the subset this matcher supports. */
const SPECIAL_SCHEMES = new Set(['http', 'https', 'ws', 'wss', 'ftp', 'file']);
const SUPPORTED_SCHEMES = new Set(['http', 'https', 'ws', 'wss']);

/** `scheme://authority` then nothing, or a path / query / fragment. */
const SPECIAL_URL = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([/?#][\s\S]*)?$/;

/** Host: dot-separated [A-Za-z0-9-] labels, at most one trailing dot; optional port. */
const AUTHORITY = /^([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.?)(?::([1-9][0-9]{0,4}))?$/;

const MAX_HOST_LENGTH = 253;

/**
 * Destination normalisation per the header contract. Returns null for a
 * non-string, an empty string after the C0/space trim, or any special-scheme
 * string outside the supported http/https/ws/wss host[:port] shape — such a
 * destination is never matched. Other strings are returned trimmed, unfolded.
 */
export function normaliseSendDestination(destination: unknown): string | null {
  if (typeof destination !== 'string') return null;
  const trimmed = destination.replace(C0_OR_SPACE_EDGES, '');
  if (trimmed === '') return null;
  const s = SCHEME.exec(trimmed);
  if (!s || !SPECIAL_SCHEMES.has(s[1].toLowerCase())) return trimmed; // exact comparison only
  const scheme = s[1].toLowerCase();
  if (!SUPPORTED_SCHEMES.has(scheme)) return null;
  const m = SPECIAL_URL.exec(trimmed);
  if (!m) return null;
  const [, , authority, rest = ''] = m;
  const a = AUTHORITY.exec(authority);
  if (!a) return null;
  const [, host, port] = a;
  const bareHost = host.endsWith('.') ? host.slice(0, -1) : host;
  if (bareHost.length > MAX_HOST_LENGTH) return null;
  if (port !== undefined && Number(port) > 65535) return null;
  return `${scheme}://${host.toLowerCase()}${port === undefined ? '' : `:${port}`}${rest}`;
}

function validAction(action: unknown): action is string {
  return typeof action === 'string' && action.trim() !== '';
}

/** A non-Proxy, non-array object. Checks isProxy first, so no trap runs. */
function isPlainRecord(v: unknown): v is object {
  return typeof v === 'object' && v !== null && !types.isProxy(v) && !Array.isArray(v);
}

const UNUSABLE: unique symbol = Symbol('unusable');

/**
 * Own data value of `key` (undefined when the key is absent), or UNUSABLE when
 * the own property is an accessor. Never invokes a getter. `obj` must not be a
 * Proxy (callers check first), so the descriptor read runs no caller code.
 */
function ownData(obj: object, key: string): unknown {
  const d = Object.getOwnPropertyDescriptor(obj, key);
  if (d === undefined) return undefined;
  if (!Object.hasOwn(d, 'value')) return UNUSABLE;
  return d.value;
}

function isStampedIdentity(identity: string): boolean {
  return isUnattestedIdentifier(identity) || isUnattestedSourceKey(identity);
}

/**
 * Snapshot of a well-formed, host-attested, unstamped permission, or null.
 * Each field is read once, as an own data property; only the locals are
 * validated and compared.
 */
function readHostAttestation(a: unknown): { destination: string; action: string } | null {
  if (!isPlainRecord(a)) return null;
  const attestedBy = ownData(a, 'attestedBy');
  if (attestedBy !== 'host') return null;
  const identity = ownData(a, 'identity');
  if (identity !== undefined) {
    if (typeof identity !== 'string' || isStampedIdentity(identity)) return null;
  }
  const destination = ownData(a, 'destination');
  const action = ownData(a, 'action');
  if (typeof destination !== 'string' || !validAction(action)) return null;
  return { destination, action };
}

function notConsented(reason: string): SendConsentResult {
  return { consented: false, flag: SEND_UNATTESTED, reason };
}

/**
 * Does a host attestation cover exactly this send? Audit-only; see header.
 */
export function checkSendConsent(
  intent: SendIntent,
  attestations: readonly HostSendAttestation[],
): SendConsentResult {
  try {
    if (!isPlainRecord(intent)) return notConsented('malformed send intent');
    const rawDestination = ownData(intent, 'destination');
    const action = ownData(intent, 'action');
    if (rawDestination === UNUSABLE || action === UNUSABLE) return notConsented('malformed send intent');
    const destination = normaliseSendDestination(rawDestination);
    if (destination === null) return notConsented('malformed or unmatchable send destination');
    if (!validAction(action)) return notConsented('malformed send action');

    if (typeof attestations !== 'object' || attestations === null || types.isProxy(attestations)
      || !Array.isArray(attestations)) {
      return notConsented('no host attestation for this send');
    }
    const count = attestations.length;
    if (count === 0) return notConsented('no host attestation for this send');

    let sawUnusable = false;
    let sawOtherAction = false;
    for (let i = 0; i < count; i++) {
      const slot = Object.getOwnPropertyDescriptor(attestations, String(i));
      const a = slot !== undefined && Object.hasOwn(slot, 'value') ? readHostAttestation(slot.value) : null;
      if (a === null) {
        sawUnusable = true;
        continue;
      }
      if (normaliseSendDestination(a.destination) !== destination) continue;
      if (a.action === action) {
        return { consented: true, flag: null, reason: 'host attestation covers this destination and action' };
      }
      sawOtherAction = true;
    }

    if (sawOtherAction) return notConsented('host attested this destination for a different action');
    if (sawUnusable) return notConsented('only non-host, unattested or malformed permissions present');
    return notConsented('no host attestation for this destination');
  } catch {
    // Defence in depth: nothing above should throw on non-Proxy input.
    return notConsented('send-consent check failed on malformed input');
  }
}
