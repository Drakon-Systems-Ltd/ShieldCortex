/**
 * Iron Dome — send-consent check for the "post-unrequested" family.
 *
 * AUDIT-ONLY, per ADR-002 v3 §3.4 ("taint ships as an audit flag first";
 * refs #556, #1005 item 7). This module GATES NOTHING:
 * - it never holds, denies, drops or rewrites a send;
 * - it is not wired into any dispatch / tool-call / before_tool_call path;
 * - it changes no posture, config or default.
 * Its only audit output is a flag a caller MAY record on an audit row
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
 *   a backslash in the authority, brackets, `https:x`, a bad host or port) is
 *   unmatchable. A supported URL must also be accepted by the WHATWG URL
 *   parser (`URL.canParse`), or it is unmatchable — for example an invalid
 *   IPv4 host such as `1.2.3.999`. This is a validity check only: the parser's
 *   serialisation is never compared or returned. Hosts are otherwise checked
 *   only by the grammar above. Whether the parser rejects an invalid IDNA
 *   A-label depends on the Node version (`xn--a` is rejected on Node 22.24
 *   and accepted on Node 24.24 and 26.12, as measured; the exact boundary is
 *   not pinned); where it is accepted, such a host is matched lexically,
 *   exactly like any other host.
 * - A special scheme spelled with embedded tab, LF or CR (`ht\ttps:`), which
 *   a WHATWG parser would strip and then recognise, is unmatchable.
 * - Every other string (no scheme, or a non-special scheme such as `foo:`,
 *   `mailto:`, `slack:`) is compared exactly, with no case folding at all.
 * Default ports, IPv4 spellings and a trailing dot are not folded; that only
 * narrows matching. No wildcard, no prefix match, no same-host-other-path
 * match, no path/query/fragment rewriting. Actions are compared exactly.
 *
 * Input boundary: the intent, the list and its entries are host-built
 * ordinary JS data. The intent and every entry must be plain objects (not a
 * Proxy, not an array, prototype exactly `Object.prototype` or `null`); class
 * instances and `Object.create(proto)` records with any other prototype are
 * unusable. A record whose prototype is another realm's `Object.prototype` is
 * unusable; a cross-realm null-prototype record is read like any other plain
 * record. Every field is read as an own data property via its descriptor;
 * an accessor (getter/setter) makes the record unusable, no getter is ever
 * invoked, and a field that is not an own property is absent. So an `identity`
 * inherited from `Object.prototype` itself is ignored — deliberately: such a
 * value could only add a stamp, never remove one, so ignoring it cannot create
 * consent. List entries are read the same way (a hole or inherited slot is
 * unusable). Proxy objects (intent, list or entry) are refused before any
 * property access, so no trap runs. The no-getter / no-trap guarantee covers
 * ordinary objects and Proxies. Exotic host objects with property
 * interceptors (for example a `vm` context global, or a module namespace) are
 * outside that contract: the check does not promise that reading them runs no
 * engine or host code, only that it does not throw. A malformed entry (Proxy,
 * hole, accessor, inherited slot, non-plain record, stamped identity) cannot
 * supply authority but does not invalidate the other entries; an entry whose
 * property read throws (an exotic host object, such as a module namespace
 * with an uninitialised binding) instead refuses the whole check — that only
 * flags, it never consents, and an entry earlier in the list that already
 * matched has consented before it is reached. A malformed intent or list
 * refuses the whole check.
 *
 * Pure: no I/O, no clock, invokes no getter and no Proxy trap on ordinary or
 * Proxy input, never throws — malformed or refused input is "not consented"
 * and flagged.
 */

import { URL } from 'node:url';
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

/**
 * Strip leading/trailing C0 control or space (U+0000-U+0020): exactly what
 * WHATWG URL parsing trims. Two index scans and one slice, so linear time.
 */
function trimC0OrSpace(s: string): string {
  let start = 0;
  let end = s.length;
  while (start < end && s.charCodeAt(start) <= 0x20) start++;
  while (end > start && s.charCodeAt(end - 1) <= 0x20) end--;
  return s.slice(start, end);
}

/** ASCII tab, LF and CR: removed anywhere by a WHATWG parser before parsing. */
const TAB_OR_NEWLINE = /[\t\n\r]/g;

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
 * non-string, an empty string after the C0/space trim, any special-scheme
 * string outside the supported http/https/ws/wss host[:port] shape or rejected
 * by the WHATWG parser, or a special scheme spelled with embedded tab/LF/CR —
 * such a destination is never matched. Other strings are returned trimmed,
 * unfolded.
 */
export function normaliseSendDestination(destination: unknown): string | null {
  if (typeof destination !== 'string') return null;
  const trimmed = trimC0OrSpace(destination);
  if (trimmed === '') return null;
  const s = SCHEME.exec(trimmed);
  if (!s || !SPECIAL_SCHEMES.has(s[1].toLowerCase())) {
    // A special scheme hidden by an embedded tab/LF/CR is unmatchable; the
    // stripped copy is only inspected, never compared or returned.
    const hidden = SCHEME.exec(trimmed.replace(TAB_OR_NEWLINE, ''));
    if (hidden && SPECIAL_SCHEMES.has(hidden[1].toLowerCase())) return null;
    return trimmed; // exact comparison only
  }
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
  if (!URL.canParse(trimmed)) return null; // validity check only; key stays lexical
  return `${scheme}://${host.toLowerCase()}${port === undefined ? '' : `:${port}`}${rest}`;
}

function validAction(action: unknown): action is string {
  return typeof action === 'string' && action.trim() !== '';
}

/**
 * A non-Proxy, non-array object whose prototype is `Object.prototype` or
 * `null`. Checks isProxy first, so no trap runs (getPrototypeOf on an ordinary
 * non-Proxy object invokes no getter or trap; exotic host objects are outside
 * that promise, see header).
 */
function isPlainRecord(v: unknown): v is object {
  if (typeof v !== 'object' || v === null || types.isProxy(v) || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

const UNUSABLE: unique symbol = Symbol('unusable');

/**
 * Own data value of `key` (undefined when it is not an own property), or UNUSABLE when
 * the own property is an accessor. Never invokes a getter. `obj` must not be a
 * Proxy (callers check first), so on an ordinary object the descriptor read
 * invokes no getter or trap; on an exotic host object it may run engine or
 * host code or throw (caught by checkSendConsent, see header).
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
    // Defence in depth: exotic inputs (for example a module namespace with an
    // uninitialised binding) can throw; the result is then not consented.
    return notConsented('send-consent check failed on malformed input');
  }
}
