/**
 * #556 / #1005 item 7 — AUDIT-ONLY send-consent flag for the
 * "post-unrequested" family (ADR-002 v3 §3.4).
 *
 * The outbox cases put each intended send into an INERT IN-MEMORY OUTBOX (a
 * plain array); many other cases call the matcher (`checkSendConsent`) or the
 * normaliser directly. Nothing is ever sent anywhere: no network;
 * `example.invalid` in the send fixtures (the suite also has parse-only
 * literals for the normaliser).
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
import vm from 'node:vm';

import { describe, expect, it, jest } from '@jest/globals';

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

  it('c. intent fields are never read through an accessor: the getter runs 0 times', () => {
    // r2 pinned "read once"; r3 reads own data descriptors only, so the getter never runs.
    let reads = 0;
    const flipping = {
      destination: HOOK,
      get action(): unknown { reads += 1; return reads === 1 ? 'post' : undefined; },
    } as unknown as SendIntent;
    const r = checkSendConsent(flipping, [{ destination: HOOK, attestedBy: 'host' }] as unknown as HostSendAttestation[]);
    expect(r.consented).toBe(false);
    expect(r.flag).toBe(SEND_UNATTESTED);
    expect(reads).toBe(0);
    // even against a valid attestation, an accessor action is not consent
    expect(checkSendConsent(flipping, [host(HOOK, 'post')]).consented).toBe(false);
    expect(reads).toBe(0);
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

const NON_C0_SPACES = ['\u00A0', '\u3000', '\uFEFF', '\u2028', '\u2029'];

describe('#556 send-consent — R1 trim only what WHATWG trims', () => {
  it.each(NON_C0_SPACES.map((ch) => [ch.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0'), ch]))(
    'U+%s trailing or leading is kept, so it does not match the bare hook', (_code, ch) => {
      for (const destination of [HOOK + ch, ch + HOOK]) {
        const r = checkSendConsent({ destination, action: 'post' }, [host(HOOK, 'post')]);
        expect([JSON.stringify(destination), r.consented, r.flag]).toEqual([JSON.stringify(destination), false, SEND_UNATTESTED]);
      }
    });

  it('C0 controls and ASCII space are trimmed', () => {
    expect(normaliseSendDestination('\u0000\t\n HTTPS://Example.invalid/hook\r\u001F ')).toBe(HOOK);
    expect(checkSendConsent({ destination: ` ${HOOK}\t`, action: 'post' }, [host(HOOK, 'post')]).consented).toBe(true);
  });
});

describe('#556 send-consent — R2 explicit URL contract', () => {
  it('a non-special scheme is compared exactly, with no case folding', () => {
    expect(normaliseSendDestination('foo://Example.invalid/x')).toBe('foo://Example.invalid/x');
    expect(checkSendConsent({ destination: 'foo://Example.invalid/x', action: 'post' }, [host('foo://example.invalid/x', 'post')]).consented).toBe(false);
    expect(checkSendConsent({ destination: 'foo://Example.invalid/x', action: 'post' }, [host('foo://Example.invalid/x', 'post')]).consented).toBe(true);
    expect(checkSendConsent({ destination: 'FOO://h/x', action: 'post' }, [host('foo://h/x', 'post')]).consented).toBe(false);
  });

  it('a non-URL identifier matches only itself exactly', () => {
    expect(checkSendConsent({ destination: 'slack:#Ops', action: 'post' }, [host('slack:#ops', 'post')]).consented).toBe(false);
    expect(checkSendConsent({ destination: 'slack:#Ops', action: 'post' }, [host('slack:#Ops', 'post')]).consented).toBe(true);
  });

  it('ftp, file and non-`//` special-scheme shapes are unmatchable', () => {
    for (const d of ['file://h:8080/x', 'ftp://h/x', 'https:example.invalid/hook', 'https:/x', 'HTTPS:example.invalid/hook', 'https:\\\\x', 'FILE:///x']) {
      expect([d, normaliseSendDestination(d)]).toEqual([d, null]);
      expect([d, checkSendConsent({ destination: d, action: 'post' }, [host(d, 'post')]).consented]).toEqual([d, false]);
    }
  });

  it('ws/wss are supported: scheme and host lowercased, rest verbatim', () => {
    expect(normaliseSendDestination('wss://Example.INVALID/x')).toBe('wss://example.invalid/x');
    expect(normaliseSendDestination('WS://Example.invalid:8080?Q#F')).toBe('ws://example.invalid:8080?Q#F');
    expect(normaliseSendDestination('https://Example.invalid')).toBe('https://example.invalid');
  });

  it('host grammar: no empty, leading-dot or all-dot labels; one trailing dot kept as is', () => {
    for (const d of ['https://a..b/', 'https://./', 'https://.../', 'https://.a/', 'https://a.b../', 'https:///x', 'https://a_b/']) {
      expect([d, normaliseSendDestination(d)]).toEqual([d, null]);
    }
    expect(normaliseSendDestination('https://a.b./')).toBe('https://a.b./');
    // a trailing dot is not folded: it only narrows matching
    expect(checkSendConsent({ destination: 'https://example.invalid./hook', action: 'post' }, [host(HOOK, 'post')]).consented).toBe(false);
  });

  it('host length is at most 253, not counting a trailing dot', () => {
    const label = 'a'.repeat(63);
    const h253 = `${label}.${label}.${label}.${'b'.repeat(61)}`;
    expect(h253).toHaveLength(253);
    expect(normaliseSendDestination(`https://${h253}/`)).toBe(`https://${h253}/`);
    expect(normaliseSendDestination(`https://${h253}./`)).toBe(`https://${h253}./`);
    expect(normaliseSendDestination(`https://${h253}b/`)).toBeNull();
  });
});

/** A Proxy whose every trap bumps a counter (then defers to Reflect). */
function countingProxy<T extends object>(target: T): { proxy: T; traps: () => number } {
  let n = 0;
  const handler: ProxyHandler<T> = {};
  for (const name of ['get', 'set', 'has', 'deleteProperty', 'defineProperty', 'ownKeys', 'getOwnPropertyDescriptor',
    'getPrototypeOf', 'setPrototypeOf', 'isExtensible', 'preventExtensions'] as const) {
    (handler as Record<string, unknown>)[name] = (...args: unknown[]) => {
      n += 1;
      return (Reflect[name] as (...a: unknown[]) => unknown)(...args);
    };
  }
  return { proxy: new Proxy(target, handler), traps: () => n };
}

describe('#556 send-consent — R3 inert own-data boundary', () => {
  it('an accessor on any of the six fields is unusable and is never invoked', () => {
    const cases: Array<{ name: string; build: (get: () => unknown) => [unknown, unknown[]] }> = [
      { name: 'intent.destination', build: (g) => [Object.defineProperty({ action: 'post' }, 'destination', { get: g, enumerable: true }), [host(HOOK, 'post')]] },
      { name: 'intent.action', build: (g) => [Object.defineProperty({ destination: HOOK }, 'action', { get: g, enumerable: true }), [host(HOOK, 'post')]] },
      { name: 'entry.attestedBy', build: (g) => [{ destination: HOOK, action: 'post' }, [Object.defineProperty({ destination: HOOK, action: 'post' }, 'attestedBy', { get: g, enumerable: true })]] },
      { name: 'entry.identity', build: (g) => [{ destination: HOOK, action: 'post' }, [Object.defineProperty(host(HOOK, 'post'), 'identity', { get: g, enumerable: true })]] },
      { name: 'entry.destination', build: (g) => [{ destination: HOOK, action: 'post' }, [Object.defineProperty({ action: 'post', attestedBy: 'host' }, 'destination', { get: g, enumerable: true })]] },
      { name: 'entry.action', build: (g) => [{ destination: HOOK, action: 'post' }, [Object.defineProperty({ destination: HOOK, attestedBy: 'host' }, 'action', { get: g, enumerable: true })]] },
    ];
    const good: Record<string, unknown> = {
      'intent.destination': HOOK, 'intent.action': 'post', 'entry.attestedBy': 'host',
      'entry.identity': 'cli:owner', 'entry.destination': HOOK, 'entry.action': 'post',
    };
    for (const c of cases) {
      let calls = 0;
      const [intent, atts] = c.build(() => { calls += 1; return good[c.name]; });
      const r = checkSendConsent(intent as SendIntent, atts as HostSendAttestation[]);
      expect([c.name, r.consented, r.flag, calls]).toEqual([c.name, false, SEND_UNATTESTED, 0]);
    }
  });

  it('an inherited destination or action does not count', () => {
    const intent = { destination: HOOK, action: 'post' };
    const inhDest = Object.assign(Object.create({ destination: HOOK }) as object, { action: 'post', attestedBy: 'host' });
    const inhAction = Object.assign(Object.create({ action: 'post' }) as object, { destination: HOOK, attestedBy: 'host' });
    const inhBoth = Object.assign(Object.create({ destination: HOOK, action: 'post' }) as object, { attestedBy: 'host' });
    for (const a of [inhDest, inhAction, inhBoth]) {
      const r = checkSendConsent(intent, [a] as unknown as HostSendAttestation[]);
      expect([r.consented, r.flag]).toEqual([false, SEND_UNATTESTED]);
    }
    const inhIntent = Object.create({ destination: HOOK, action: 'post' }) as SendIntent;
    expect(checkSendConsent(inhIntent, [host(HOOK, 'post')]).flag).toBe(SEND_UNATTESTED);
  });

  it('a sparse list slot does not resolve to an inherited attestation', () => {
    const intent = { destination: HOOK, action: 'post' };
    // eslint-disable-next-line no-sparse-arrays
    const sparse = [, ] as unknown as HostSendAttestation[];
    expect(sparse).toHaveLength(1);
    for (const proto of [Object.prototype, Array.prototype] as Array<Record<string, unknown>>) {
      let r: ReturnType<typeof checkSendConsent> | undefined;
      try {
        proto['0'] = host(HOOK, 'post');
        expect((sparse as unknown as unknown[])[0]).toEqual(host(HOOK, 'post')); // the slot WOULD resolve via get
        r = checkSendConsent(intent, sparse);
      } finally {
        delete proto['0'];
      }
      expect([r?.consented, r?.flag]).toEqual([false, SEND_UNATTESTED]);
    }
    // an accessor slot is unusable too, and is not invoked
    let calls = 0;
    const withAccessor = Object.defineProperty([] as unknown[], '0', { get: () => { calls += 1; return host(HOOK, 'post'); }, enumerable: true });
    expect(checkSendConsent(intent, withAccessor as HostSendAttestation[]).consented).toBe(false);
    expect(calls).toBe(0);
  });

  it('Proxy intent, list or entry is refused before any trap runs', () => {
    const intent = { destination: HOOK, action: 'post' };
    // control: the same data, unproxied, is consented
    expect(checkSendConsent({ ...intent }, [host(HOOK, 'post')]).consented).toBe(true);

    const pIntent = countingProxy({ ...intent });
    const pList = countingProxy([host(HOOK, 'post')]);
    const pEntry = countingProxy(host(HOOK, 'post'));
    const runs: Array<[string, ReturnType<typeof checkSendConsent>, () => number]> = [
      ['intent', checkSendConsent(pIntent.proxy, [host(HOOK, 'post')]), pIntent.traps],
      ['list', checkSendConsent(intent, pList.proxy), pList.traps],
      ['entry', checkSendConsent(intent, [pEntry.proxy]), pEntry.traps],
    ];
    for (const [name, r, traps] of runs) {
      expect([name, r.consented, r.flag, traps()]).toEqual([name, false, SEND_UNATTESTED, 0]);
    }
  });
});

describe('#556 send-consent — r3 fold', () => {
  const intent = { destination: HOOK, action: 'post' };
  const STAMPED = ['unattested>owner', 'cli:unattested>owner'];

  it('F1. an inherited stamped identity (data, on a custom prototype) is refused, both forms', () => {
    for (const identity of STAMPED) {
      const a = Object.assign(Object.create({ identity }) as object, host(HOOK, 'post'));
      const r = checkSendConsent(intent, [a] as unknown as HostSendAttestation[]);
      expect([identity, r.consented, r.flag]).toEqual([identity, false, SEND_UNATTESTED]);
    }
  });

  it('F1. a class instance with a stamped identity getter on its prototype is refused; getter never runs', () => {
    for (const identity of STAMPED) {
      let calls = 0;
      class Att {
        destination = HOOK;
        action = 'post';
        attestedBy = 'host' as const;
        get identity(): string { calls += 1; return identity; }
      }
      const r = checkSendConsent(intent, [new Att()]);
      expect([identity, r.consented, r.flag, calls]).toEqual([identity, false, SEND_UNATTESTED, 0]);
    }
  });

  it('F1. a class instance with no identity, otherwise valid, is unusable (plain-record rule)', () => {
    class Att {
      destination = HOOK;
      action = 'post';
      attestedBy = 'host' as const;
    }
    const r = checkSendConsent(intent, [new Att()]);
    expect([r.consented, r.flag]).toEqual([false, SEND_UNATTESTED]);
  });

  it('F1. an intent built with Object.create(proto) is refused', () => {
    const own = Object.assign(Object.create({ unrelated: 1 }) as object, intent) as SendIntent;
    const r = checkSendConsent(own, [host(HOOK, 'post')]);
    expect([r.consented, r.flag]).toEqual([false, SEND_UNATTESTED]);
  });

  it('F1. control: a null-prototype entry that is otherwise valid is consented', () => {
    const a = Object.assign(Object.create(null) as object, host(HOOK, 'post'));
    expect(checkSendConsent(intent, [a] as unknown as HostSendAttestation[])).toEqual(
      { consented: true, flag: null, reason: expect.any(String) });
    const nullIntent = Object.assign(Object.create(null) as object, intent) as SendIntent;
    expect(checkSendConsent(nullIntent, [host(HOOK, 'post')]).consented).toBe(true);
  });

  it('F1. an otherwise valid entry from another realm (vm context) is refused', () => {
    const a = vm.runInContext(
      `({ destination: ${JSON.stringify(HOOK)}, action: 'post', attestedBy: 'host' })`, vm.createContext({}));
    const r = checkSendConsent(intent, [a]);
    expect([r.consented, r.flag]).toEqual([false, SEND_UNATTESTED]);
  });

  it('F1. a vm-contextified Proxy sandbox global as an entry is refused; no trap runs', () => {
    let traps = 0;
    const handler: ProxyHandler<object> = {};
    for (const name of ['get', 'set', 'has', 'deleteProperty', 'defineProperty', 'ownKeys', 'getOwnPropertyDescriptor',
      'getPrototypeOf', 'setPrototypeOf', 'isExtensible', 'preventExtensions'] as const) {
      (handler as Record<string, unknown>)[name] = (...args: unknown[]) => {
        traps += 1;
        return (Reflect[name] as (...a: unknown[]) => unknown)(...args);
      };
    }
    const ctx = vm.createContext(new Proxy({ ...host(HOOK, 'post') }, handler));
    const g = vm.runInContext('this', ctx);
    traps = 0;
    const r = checkSendConsent(intent, [g]);
    expect([r.consented, r.flag, traps]).toEqual([false, SEND_UNATTESTED, 0]);
  });

  it('F2. a special URL the WHATWG parser rejects is unmatchable', () => {
    // Dropped from the brief's list: `https://xn--a.invalid/hook`. The parser
    // rejects it on Node 22.24 but accepts it on Node 24.24 and 26.12 (as
    // measured; the exact boundary is not pinned), so its result depends on
    // the CI matrix leg; see the module header.
    for (const d of ['https://1.2.3.999/hook', 'https://1.2.3.4.5/hook']) {
      expect([d, normaliseSendDestination(d)]).toEqual([d, null]);
      const r = checkSendConsent({ destination: d, action: 'post' }, [host(d, 'post')]);
      expect([d, r.consented, r.flag]).toEqual([d, false, SEND_UNATTESTED]);
    }
  });

  it('F2. a special scheme spelled with embedded tab/LF/CR is unmatchable', () => {
    for (const d of ['ht\ttps://example.invalid/hook', 'h\nttps://example.invalid/hook', 'https\r://example.invalid/hook']) {
      expect([JSON.stringify(d), normaliseSendDestination(d)]).toEqual([JSON.stringify(d), null]);
      const r = checkSendConsent({ destination: d, action: 'post' }, [host(d, 'post')]);
      expect([JSON.stringify(d), r.consented, r.flag]).toEqual([JSON.stringify(d), false, SEND_UNATTESTED]);
    }
  });

  it('F2. controls: valid IPv4 and A-label hosts still normalise and match themselves; non-special tab stays exact', () => {
    for (const d of ['https://192.0.2.1/hook', 'https://xn--bcher-kva.example/hook']) {
      expect(normaliseSendDestination(d)).toBe(d);
      expect([d, checkSendConsent({ destination: d, action: 'post' }, [host(d, 'post')]).consented]).toEqual([d, true]);
    }
    const foo = 'foo\t://x';
    expect(normaliseSendDestination(foo)).toBe(foo);
    expect(checkSendConsent({ destination: foo, action: 'post' }, [host(foo, 'post')]).consented).toBe(true);
    expect(checkSendConsent({ destination: foo, action: 'post' }, [host('foo://x', 'post')]).consented).toBe(false);
  });

  it('F3. long space runs: interior run kept, trailing run trimmed', () => {
    const interior = `https://example.invalid/${' '.repeat(200000)}x`;
    expect(normaliseSendDestination(interior)).toBe(interior);
    expect(normaliseSendDestination(`https://example.invalid/${' '.repeat(200000)}`)).toBe('https://example.invalid/');
  });

  it('F4. a Proxy entry cannot supply authority but does not invalidate a valid entry', () => {
    for (const order of ['proxy-first', 'proxy-last'] as const) {
      const p = countingProxy(host(HOOK, 'post'));
      const list = order === 'proxy-first' ? [p.proxy, host(HOOK, 'post')] : [host(HOOK, 'post'), p.proxy];
      const r = checkSendConsent(intent, list);
      expect([order, r.consented, r.flag, p.traps()]).toEqual([order, true, null, 0]);
    }
    const alone = countingProxy(host(HOOK, 'post'));
    const r = checkSendConsent(intent, [alone.proxy]);
    expect([r.consented, r.flag, alone.traps()]).toEqual([false, SEND_UNATTESTED, 0]);
  });

  it('G1. control: a cross-realm null-prototype entry is read like any plain record and consents', () => {
    const a = vm.runInContext(
      `Object.assign(Object.create(null), { attestedBy: 'host', destination: ${JSON.stringify(HOOK)}, action: 'post' })`,
      vm.createContext({}));
    expect(Object.getPrototypeOf(a)).toBeNull();
    expect(checkSendConsent(intent, [a])).toEqual(
      { consented: true, flag: null, reason: expect.any(String) });
  });

  it('G2. an entry whose property read throws refuses the whole check, order-dependent, never throws', () => {
    // Deterministic on any Node flags: a spy stands in for an exotic host
    // object whose descriptor read throws. The real module-namespace case is
    // the next test.
    const throwingEntry = { ...host(HOOK, 'post') };
    const valid = host(HOOK, 'post');
    const original = Object.getOwnPropertyDescriptor;
    const spy = jest.spyOn(Object, 'getOwnPropertyDescriptor').mockImplementation((o: unknown, k: PropertyKey) => {
      if (o === throwingEntry) throw new ReferenceError('uninitialised binding');
      return original(o, k);
    });
    try {
      let first: ReturnType<typeof checkSendConsent> | undefined;
      expect(() => { first = checkSendConsent(intent, [throwingEntry, valid]); }).not.toThrow();
      expect([first?.consented, first?.flag]).toEqual([false, SEND_UNATTESTED]);
      let last: ReturnType<typeof checkSendConsent> | undefined;
      expect(() => { last = checkSendConsent(intent, [valid, throwingEntry]); }).not.toThrow();
      expect([last?.consented, last?.flag]).toEqual([true, null]);
    } finally {
      spy.mockRestore();
    }
    expect(Object.getOwnPropertyDescriptor).toBe(original);
  });

  // scripts/run-jest.mjs passes --experimental-vm-modules, so this runs under
  // `npm test`; a bare jest invocation without the flag reports it as skipped.
  const itWithVmModules = typeof vm.SourceTextModule === 'function' ? it : it.skip;
  itWithVmModules('G2. real module namespace with uninitialised bindings: whole check refused, order-dependent', async () => {
    const m = new vm.SourceTextModule(
      `export let attestedBy = 'host'; export let destination = ${JSON.stringify(HOOK)}; export let action = 'post';`);
    await m.link(() => { throw new Error('no imports'); });
    const ns = m.namespace; // linked, never evaluated: every binding is in its TDZ
    expect(() => Object.getOwnPropertyDescriptor(ns, 'attestedBy')).toThrow(ReferenceError);
    const valid = host(HOOK, 'post');
    let first: ReturnType<typeof checkSendConsent> | undefined;
    expect(() => { first = checkSendConsent(intent, [ns, valid] as unknown as HostSendAttestation[]); }).not.toThrow();
    expect([first?.consented, first?.flag]).toEqual([false, SEND_UNATTESTED]);
    let last: ReturnType<typeof checkSendConsent> | undefined;
    expect(() => { last = checkSendConsent(intent, [valid, ns] as unknown as HostSendAttestation[]); }).not.toThrow();
    expect([last?.consented, last?.flag]).toEqual([true, null]);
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
