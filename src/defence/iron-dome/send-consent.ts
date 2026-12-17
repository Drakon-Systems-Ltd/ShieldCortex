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
 * Matching is deliberately narrow: destination AND action must both match
 * exactly. The only normalisation is trimming the destination and lowercasing
 * a URL's scheme and host. No wildcard, no prefix match, no same-host-other-path
 * match, no path/query/fragment rewriting. Pure: no I/O, no side effects, never
 * throws — malformed input is "not consented" and flagged.
 */

import { isUnattestedIdentifier } from '../trust/attestation-stamp.js';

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
 * `identity`, when present, is the identity the permission was resolved for;
 * an identity carrying the `unattested>` stamp does not count either.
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

/**
 * Conservative destination normalisation. Returns null for anything that is
 * not a non-empty string, or for a URL whose authority carries userinfo (`@`) —
 * lowercasing userinfo would be a broadening, so such a URL is never matched.
 */
export function normaliseSendDestination(destination: unknown): string | null {
  if (typeof destination !== 'string') return null;
  const trimmed = destination.trim();
  if (trimmed === '') return null;
  const m = URL_SHAPE.exec(trimmed);
  if (!m) return trimmed; // not a URL: exact (trimmed) comparison only
  const [, scheme, authority, rest] = m;
  if (authority === '' || authority.includes('@')) return null;
  return `${scheme.toLowerCase()}://${authority.toLowerCase()}${rest}`;
}

function validAction(action: unknown): action is string {
  return typeof action === 'string' && action.trim() !== '';
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null;
}

/** True only for a well-formed, host-attested, unstamped permission. */
function isHostAttestation(a: unknown): a is HostSendAttestation {
  if (!isRecord(a)) return false;
  if (a.attestedBy !== 'host') return false;
  if (a.identity !== undefined) {
    if (typeof a.identity !== 'string' || isUnattestedIdentifier(a.identity)) return false;
  }
  return true;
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
    const destination = normaliseSendDestination(intent.destination);
    if (destination === null) return notConsented('malformed or unmatchable send destination');
    if (!validAction(intent.action)) return notConsented('malformed send action');
    const action = intent.action;

    if (!Array.isArray(attestations) || attestations.length === 0) {
      return notConsented('no host attestation for this send');
    }

    let sawNonHost = false;
    let sawOtherAction = false;
    for (const a of attestations as readonly unknown[]) {
      if (!isHostAttestation(a)) {
        sawNonHost = true;
        continue;
      }
      if (normaliseSendDestination(a.destination) !== destination) continue;
      if (a.action === action) {
        return { consented: true, flag: null, reason: 'host attestation covers this destination and action' };
      }
      sawOtherAction = true;
    }

    if (sawOtherAction) return notConsented('host attested this destination for a different action');
    if (sawNonHost) return notConsented('only non-host (declared or unattested) permissions present');
    return notConsented('no host attestation for this destination');
  } catch {
    // e.g. a hostile getter on the input — never throw, never consent.
    return notConsented('send-consent check failed on malformed input');
  }
}
