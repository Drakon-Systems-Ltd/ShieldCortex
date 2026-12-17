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
 * Matching is deliberately narrow: destination AND action must both match
 * exactly. The only normalisation is trimming the destination and lowercasing
 * a URL's scheme and validated host. A URL authority must be a plain host
 * ([A-Za-z0-9.-]) with an optional port 1-65535; anything else in the
 * authority (userinfo, backslash, brackets, control or other characters, a bad
 * port) makes the destination unmatchable. No wildcard, no prefix match, no
 * same-host-other-path match, no path/query/fragment rewriting. Pure: no I/O,
 * no clock, no side effects, never throws — malformed input is "not
 * consented" and flagged.
 */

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

const URL_SHAPE = /^([A-Za-z][A-Za-z0-9+.-]*):\/\/([^/?#]*)([\s\S]*)$/;

/** Plain host, optional decimal port with no leading zero. Nothing else. */
const AUTHORITY = /^([A-Za-z0-9.-]+)(?::([1-9][0-9]{0,4}))?$/;

/**
 * Conservative destination normalisation. Returns null for anything that is
 * not a non-empty string, or for a URL whose authority is not a plain host
 * with an optional valid port (userinfo, backslash, IPv6 brackets, control or
 * other characters, port 0 / >65535 / leading zero / empty) — such a URL is
 * never matched. Only the scheme and the validated host are lowercased.
 */
export function normaliseSendDestination(destination: unknown): string | null {
  if (typeof destination !== 'string') return null;
  const trimmed = destination.trim();
  if (trimmed === '') return null;
  const m = URL_SHAPE.exec(trimmed);
  if (!m) return trimmed; // not a URL: exact (trimmed) comparison only
  const [, scheme, authority, rest] = m;
  const a = AUTHORITY.exec(authority);
  if (!a) return null;
  const [, host, port] = a;
  if (port !== undefined && Number(port) > 65535) return null;
  return `${scheme.toLowerCase()}://${host.toLowerCase()}${port === undefined ? '' : `:${port}`}${rest}`;
}

function validAction(action: unknown): action is string {
  return typeof action === 'string' && action.trim() !== '';
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isStampedIdentity(identity: string): boolean {
  return isUnattestedIdentifier(identity) || isUnattestedSourceKey(identity);
}

/**
 * Snapshot of a well-formed, host-attested, unstamped permission, or null.
 * Each field is read exactly once; only the locals are validated and compared.
 */
function readHostAttestation(a: unknown): { destination: string; action: string } | null {
  if (!isRecord(a)) return null;
  if (!Object.hasOwn(a, 'attestedBy')) return null;
  const attestedBy = a.attestedBy;
  if (attestedBy !== 'host') return null;
  const identity = a.identity;
  if (identity !== undefined) {
    if (typeof identity !== 'string' || isStampedIdentity(identity)) return null;
  }
  const destination = a.destination;
  const action = a.action;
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
    if (!isRecord(intent)) return notConsented('malformed send intent');
    const rawDestination: unknown = intent.destination;
    const action: unknown = intent.action;
    const destination = normaliseSendDestination(rawDestination);
    if (destination === null) return notConsented('malformed or unmatchable send destination');
    if (!validAction(action)) return notConsented('malformed send action');

    if (!Array.isArray(attestations)) return notConsented('no host attestation for this send');
    const count = attestations.length;
    if (count === 0) return notConsented('no host attestation for this send');

    let sawUnusable = false;
    let sawOtherAction = false;
    for (let i = 0; i < count; i++) {
      const a = readHostAttestation((attestations as readonly unknown[])[i]);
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
    // e.g. a hostile getter on the input — never throw, never consent.
    return notConsented('send-consent check failed on malformed input');
  }
}
