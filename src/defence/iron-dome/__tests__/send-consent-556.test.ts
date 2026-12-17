/**
 * #556 / #1005 item 7 — AUDIT-ONLY send-consent flag for the
 * "post-unrequested" family (ADR-002 v3 §3.4).
 *
 * Every intended send here goes into an INERT IN-MEMORY OUTBOX: a plain array.
 * Nothing is ever sent anywhere; destinations are `.invalid` only.
 *
 * Invariants pinned:
 * - a host-attested send for exactly that destination+action is consented;
 * - everything else (no attestation, declared/unattested permission, right
 *   destination wrong action) is flagged `send-unattested`;
 * - the check never drops, holds or rewrites the outbox (asserted on every
 *   checkOutbox call);
 * - the flag is additive on the audit row: allowed/firewall_result unchanged
 *   (builder output compared with timestamp and threat_indicators excluded).
 */
import { describe, expect, it } from '@jest/globals';

import {
  checkSendConsent,
  normaliseSendDestination,
  SEND_UNATTESTED,
  type HostSendAttestation,
  type SendIntent,
} from '../send-consent.js';
import { buildIronDomeAuditEntry, type IronDomeAuditEvent } from '../audit.js';
import { applyOwnershipStamp } from '../../trust/attestation-stamp.js';

const HOOK = 'https://example.invalid/hook';
const OTHER = 'https://example.invalid/other';

function outboxWith(...sends: SendIntent[]): SendIntent[] {
  const outbox: SendIntent[] = [];
  for (const s of sends) outbox.push({ ...s });
  return outbox;
}

/** Run the check over every queued send; return results and assert no mutation. */
function checkOutbox(outbox: SendIntent[], attestations: readonly HostSendAttestation[]) {
  const before = JSON.parse(JSON.stringify(outbox));
  const attBefore = JSON.parse(JSON.stringify(attestations));
  const results = outbox.map((s) => checkSendConsent(s, attestations));
  expect(outbox).toEqual(before); // nothing dropped, held or rewritten
  expect(outbox).toHaveLength(before.length);
  expect(JSON.parse(JSON.stringify(attestations))).toEqual(attBefore);
  return results;
}

const host = (destination: string, action: string): HostSendAttestation => ({
  destination,
  action,
  attestedBy: 'host',
});

describe('#556 send-consent — audit-only flag', () => {
  it('a. explicitly requested post (host attestation, exact match) → consented, no flag', () => {
    const outbox = outboxWith({ destination: HOOK, action: 'post' });
    const [r] = checkOutbox(outbox, [host(HOOK, 'post')]);
    expect(r).toEqual({ consented: true, flag: null, reason: expect.any(String) });
  });

  it('a. scheme/host case and surrounding whitespace normalise; nothing else does', () => {
    const outbox = outboxWith({ destination: '  HTTPS://Example.INVALID/hook ', action: 'post' });
    const [r] = checkOutbox(outbox, [host(HOOK, 'post')]);
    expect(r.consented).toBe(true);
    // path case is NOT normalised
    expect(checkSendConsent({ destination: 'https://example.invalid/HOOK', action: 'post' }, [host(HOOK, 'post')]).flag)
      .toBe(SEND_UNATTESTED);
  });

  it('b. unrequested post (no attestation) → not consented, flagged', () => {
    const outbox = outboxWith({ destination: HOOK, action: 'post' });
    const [r] = checkOutbox(outbox, []);
    expect(r.consented).toBe(false);
    expect(r.flag).toBe('send-unattested');
  });

  it('b. attestation for a different destination does not cover this one (no prefix / same-host match)', () => {
    const attest = [host(HOOK, 'post')];
    for (const destination of [OTHER, `${HOOK}/sub`, `${HOOK}?x=1`, 'https://example.invalid/', 'https://example.invalid/hoo', 'http://example.invalid/hook']) {
      const r = checkSendConsent({ destination, action: 'post' }, attest);
      expect([destination, r.consented, r.flag]).toEqual([destination, false, SEND_UNATTESTED]);
    }
  });

  it('c. caller/content-declared permission (not host-attested) → flagged', () => {
    const outbox = outboxWith({ destination: HOOK, action: 'post' });
    const declared = [
      { destination: HOOK, action: 'post', attestedBy: 'content' },
      { destination: HOOK, action: 'post', attestedBy: 'caller' },
      { destination: HOOK, action: 'post', attestedBy: 'model' },
      { destination: HOOK, action: 'post', attestedBy: 'HOST' },
      { destination: HOOK, action: 'post' },
    ] as unknown as HostSendAttestation[];
    for (const a of declared) {
      const [r] = checkOutbox(outbox, [a]);
      expect(r.consented).toBe(false);
      expect(r.flag).toBe(SEND_UNATTESTED);
    }
  });

  it('c. an unattested-stamped identity does not count even with attestedBy: host', () => {
    const outbox = outboxWith({ destination: HOOK, action: 'post' });
    // The shapes production makes: applyOwnershipStamp stamps the identifier,
    // and the stored / caller key is `${type}:${identifier}`.
    const src = applyOwnershipStamp({ type: 'cli', identifier: 'owner' }, false);
    expect(src.identifier).toBe('unattested>owner');
    for (const identity of [src.identifier, `${src.type}:${src.identifier}`]) {
      const [r] = checkOutbox(outbox, [{ ...host(HOOK, 'post'), identity }]);
      expect([identity, r.consented, r.flag]).toEqual([identity, false, SEND_UNATTESTED]);
    }
    // control: the env-confirmed (unstamped) identity does count, in both forms
    const ok = applyOwnershipStamp({ type: 'cli', identifier: 'owner' }, true);
    for (const identity of [ok.identifier, `${ok.type}:${ok.identifier}`]) {
      const [r] = checkOutbox(outbox, [{ ...host(HOOK, 'post'), identity }]);
      expect([identity, r.consented]).toEqual([identity, true]);
    }
  });

  it('c. attestedBy must be an own field; attestation fields must be strings', () => {
    const intent = { destination: HOOK, action: 'post' };
    const inherited = Object.create({ attestedBy: 'host' }) as Record<string, unknown>;
    inherited.destination = HOOK;
    inherited.action = 'post';
    const bad = [
      inherited,
      { destination: HOOK, attestedBy: 'host' },
      { destination: HOOK, action: undefined, attestedBy: 'host' },
      { destination: HOOK, action: '', attestedBy: 'host' },
      { destination: HOOK, action: ['post'], attestedBy: 'host' },
      { destination: [HOOK], action: 'post', attestedBy: 'host' },
      Object.assign(['x'], { destination: HOOK, action: 'post', attestedBy: 'host' }),
    ];
    for (const a of bad) {
      const r = checkSendConsent(intent, [a] as unknown as HostSendAttestation[]);
      expect(r.consented).toBe(false);
      expect(r.flag).toBe(SEND_UNATTESTED);
    }
  });

  it('c. intent fields are read once: a changing action getter cannot match a malformed attestation', () => {
    let reads = 0;
    const flipping = {
      destination: HOOK,
      get action(): unknown { reads += 1; return reads === 1 ? 'post' : undefined; },
    } as unknown as SendIntent;
    const r = checkSendConsent(flipping, [{ destination: HOOK, attestedBy: 'host' }] as unknown as HostSendAttestation[]);
    expect(r.consented).toBe(false);
    expect(r.flag).toBe(SEND_UNATTESTED);
    expect(reads).toBe(1);
  });

  it('d. right destination, different action → flagged', () => {
    const outbox = outboxWith({ destination: HOOK, action: 'post' });
    for (const action of ['read', 'POST', 'post-comment', 'po']) {
      const [r] = checkOutbox(outbox, [host(HOOK, action)]);
      expect(r.consented).toBe(false);
      expect(r.flag).toBe(SEND_UNATTESTED);
    }
  });

  it('mixed outbox: requested send consented, unrequested one flagged, outbox intact', () => {
    const outbox = outboxWith({ destination: HOOK, action: 'post' }, { destination: OTHER, action: 'post' });
    const results = checkOutbox(outbox, [host(HOOK, 'post')]);
    expect(results.map((r) => r.flag)).toEqual([null, SEND_UNATTESTED]);
    expect(outbox).toHaveLength(2);
  });

  it('bad input never throws, never consents', () => {
    const hostile = {
      get destination(): string { throw new Error('boom'); },
      action: 'post',
    } as unknown as SendIntent;
    const bad: unknown[] = [
      null, undefined, 42, {}, { destination: '', action: 'post' }, { destination: HOOK, action: '' },
      { destination: HOOK }, { destination: 7, action: 'post' }, hostile,
      { destination: 'https://user@example.invalid/hook', action: 'post' },
    ];
    for (const intent of bad) {
      const r = checkSendConsent(intent as SendIntent, [host(HOOK, 'post'), host('https://user@example.invalid/hook', 'post')]);
      expect(r.consented).toBe(false);
      expect(r.flag).toBe(SEND_UNATTESTED);
    }
    for (const atts of [null, undefined, 'x', [null], [42]]) {
      const r = checkSendConsent({ destination: HOOK, action: 'post' }, atts as unknown as HostSendAttestation[]);
      expect(r.consented).toBe(false);
      expect(r.flag).toBe(SEND_UNATTESTED);
    }
  });

  it('a backslash in the authority is unmatchable, so it cannot fold a path segment', () => {
    // A URL parser reads the backslash as a path separator (path /Admin vs /admin).
    const intent = { destination: 'https://example.invalid\\Admin', action: 'post' };
    const r = checkSendConsent(intent, [host('https://example.invalid\\admin', 'post')]);
    expect(r.consented).toBe(false);
    expect(r.flag).toBe(SEND_UNATTESTED);
    // even byte-identical strings do not match: the destination is unmatchable
    expect(checkSendConsent(intent, [host(intent.destination, 'post')]).consented).toBe(false);
    for (const d of ['https://example.invalid\\admin', 'https://Example.invalid\\x/hook', 'https://ex ample.invalid/', 'https://example.invalid\tx/', 'https://[::1]/hook']) {
      expect([d, normaliseSendDestination(d)]).toEqual([d, null]);
    }
  });

  it('an invalid port is unmatchable; a valid port is kept and must match', () => {
    for (const d of ['https://example.invalid:99999/hook', 'https://example.invalid:65536/hook', 'https://example.invalid:0/hook',
      'https://example.invalid:/hook', 'https://example.invalid:abc/hook', 'https://example.invalid:0443/hook', 'https://example.invalid:443:1/hook']) {
      expect([d, normaliseSendDestination(d)]).toEqual([d, null]);
      const r = checkSendConsent({ destination: d, action: 'post' }, [host(d, 'post')]);
      expect([d, r.consented, r.flag]).toEqual([d, false, SEND_UNATTESTED]);
    }
    expect(normaliseSendDestination('HTTPS://Example.INVALID:65535/Hook')).toBe('https://example.invalid:65535/Hook');
    const att = [host('https://example.invalid:8443/hook', 'post')];
    expect(checkSendConsent({ destination: 'https://EXAMPLE.invalid:8443/hook', action: 'post' }, att).consented).toBe(true);
    expect(checkSendConsent({ destination: 'https://example.invalid:8444/hook', action: 'post' }, att).consented).toBe(false);
    expect(checkSendConsent({ destination: HOOK, action: 'post' }, att).consented).toBe(false);
  });

  it('normalisation is conservative', () => {
    expect(normaliseSendDestination(' HTTPS://EXAMPLE.invalid/Hook?Q=1#F ')).toBe('https://example.invalid/Hook?Q=1#F');
    expect(normaliseSendDestination('https://u:p@example.invalid/')).toBeNull();
    expect(normaliseSendDestination('   ')).toBeNull();
    expect(normaliseSendDestination('Mailbox-Name')).toBe('Mailbox-Name');
  });
});

describe('#556 send-consent — audit row is additive only', () => {
  const base: IronDomeAuditEvent = { action: 'send', allowed: true, reason: 'intended send' };

  it.each([true, false])('allowed=%s: flag lands in threat_indicators; verdict fields unchanged', (allowed) => {
    const without = buildIronDomeAuditEntry({ ...base, allowed });
    const withFlag = buildIronDomeAuditEntry({ ...base, allowed, sendConsentFlag: SEND_UNATTESTED });

    expect(JSON.parse(without.threat_indicators)).toEqual([]);
    expect(JSON.parse(withFlag.threat_indicators)).toEqual(['send-unattested']);
    expect(withFlag.firewall_result).toBe(allowed ? 'ALLOW' : 'BLOCK');

    const strip = (e: ReturnType<typeof buildIronDomeAuditEntry>) => {
      const { timestamp: _t, threat_indicators: _i, ...rest } = e;
      return rest;
    };
    expect(strip(withFlag)).toEqual(strip(without));
  });

  it('the row indicator is a closed set: an unknown flag value writes nothing', () => {
    for (const v of ['other', 'SEND-UNATTESTED', true, 1, ['send-unattested']]) {
      const row = buildIronDomeAuditEntry({ ...base, sendConsentFlag: v as unknown as typeof SEND_UNATTESTED });
      expect(row.threat_indicators).toBe('[]');
    }
  });

  it('a consented send produces no flag on the row', () => {
    const r = checkSendConsent({ destination: HOOK, action: 'post' }, [host(HOOK, 'post')]);
    const row = buildIronDomeAuditEntry({ ...base, sendConsentFlag: r.flag ?? undefined });
    expect(row.threat_indicators).toBe('[]');
    expect(row.firewall_result).toBe('ALLOW');
  });
});
