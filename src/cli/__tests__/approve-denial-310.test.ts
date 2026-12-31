/**
 * #310 — `shieldcortex approve --denial <actionId>`, the TTY half of retry
 * control.
 *
 * This is the only surface that can widen a retry grant beyond its default
 * (`--any-origin` drops the directory binding, `--override-deny` overrules the
 * operator's own earlier Deny), so the tests below are mostly about what has
 * to be TRUE before either of those happens: a real TTY, and a typed
 * confirmation that names what is being handed out.
 */
import { describe, it, expect, beforeEach, afterEach } from '@jest/globals';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { runApprove } from '../approve.js';
import { fencedStateFile } from '../../defence/iron-dome/__tests__/fenced-state-fixture.js';
import {
  EXACT_CALL_DIGEST_VERSION,
  NO_EXACT_RECORD_MESSAGE,
  canonicaliseCwd,
  claimCardLaunch,
  consumeRetryGrant,
  exactCallDigest,
  fingerprintId,
  getRetryRow,
  grantRetry,
  hashToolCall,
  isDenySuppressed,
  recordDenialFingerprint,
  recordDenySuppression,
  retryControlPath,
} from '../../defence/iron-dome/retry-control.js';

const CALL = { command: 'sudo modprobe softdog' };
const HASH = hashToolCall('Bash', CALL);
const EXACT = exactCallDigest('Bash', CALL);
const ACTION_ID = 'act-00000000000000ab';

describe('#310 — approve --denial', () => {
  let home: string;
  let cwd: string;
  let t0: number;

  const sink = () => {
    const lines: string[] = [];
    return { lines, write: (m: string) => { lines.push(m); }, text: () => lines.join('\n') };
  };
  // #502: grant paths now require provenance as well as a TTY. Tests that
  // already inject `interactive: true, provenance: human` (a human at a keyboard) also inject
  // a passing provenance so they still exercise the grant, not the new gate.
  const human = () => ({ ok: true as const, reason: null, detail: 'ok', chain: [] as string[] });

  beforeEach(() => {
    home = mkdtempSync(join(tmpdir(), 'sc-approve-denial-'));
    mkdirSync(join(home, '.shieldcortex'), { recursive: true });
    cwd = mkdtempSync(join(tmpdir(), 'sc-approve-job-'));
    t0 = 1_760_000_000_000;
  });

  afterEach(() => {
    for (const dir of [home, cwd]) {
      try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    }
  });

  function denial(opts: { cwd?: string | null; actionId?: string } = {}) {
    return recordDenialFingerprint(
      {
        hash: HASH,
        tool: 'Bash',
        actionId: opts.actionId ?? ACTION_ID,
        signals: ['privilege-escalation'],
        redactedSurface: 'Bash: [redacted action surface] fields=command',
        cwd: opts.cwd === undefined ? cwd : (opts.cwd ?? undefined),
        exactDigest: EXACT,
      },
      { home, now: t0 },
    );
  }

  it('lists headless denials without needing a TTY — looking is not granting', () => {
    denial();
    const out = sink();
    const code = runApprove(['--denial'], {
      home, now: t0, interactive: false, log: out.write, error: out.write,
    });

    expect(code).toBe(0);
    expect(out.text()).toContain(ACTION_ID);
    expect(out.text()).toContain('headless denials');
    expect(out.text()).toContain('shieldcortex approve --denial <actionId>');
    // Nothing was granted by looking.
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();
  });

  it('refuses to authorise a retry when stdio is not a TTY', () => {
    denial();
    const out = sink();
    const code = runApprove(['--denial', ACTION_ID], {
      home, now: t0, interactive: false, log: out.write, error: out.write,
    });

    expect(code).toBe(1);
    expect(out.text()).toMatch(/interactive terminal/i);
    expect(consumeRetryGrant({ hash: HASH, exactDigest: EXACT, origin: { cwd, tool: 'Bash' } }, { home, now: t0 })).toBeNull();
  });

  it('authorises exactly one scoped retry, and says so truthfully', () => {
    denial();
    const out = sink();
    const code = runApprove(['--denial', ACTION_ID, '--ttl', '20'], {
      home, now: t0, interactive: true, provenance: human, log: out.write, error: out.write,
    });

    expect(code).toBe(0);
    const text = out.text();
    expect(text).toContain('Authorised ONE retry');
    expect(text).toContain('Single use');
    expect(text).toContain(`Scope: ${canonicaliseCwd(cwd)}`);
    expect(text).toContain('tool Bash');
    expect(text).toContain('20 minute(s) from now');
    expect(text).toContain(new Date(t0 + 20 * 60_000).toISOString());

    const grant = getRetryRow({ hash: HASH, cwd }, { home })!.grant!;
    expect(grant.ttlMs).toBe(20 * 60_000);
    expect(grant.via).toBe('tty');
    // Exactly one: it spends, then it is gone.
    expect(consumeRetryGrant({ hash: HASH, exactDigest: EXACT, origin: { cwd, tool: 'Bash' } }, { home, now: t0 + 1_000 })).not.toBeNull();
    expect(consumeRetryGrant({ hash: HASH, exactDigest: EXACT, origin: { cwd, tool: 'Bash' } }, { home, now: t0 + 2_000 })).toBeNull();
  });

  it('does not extend a live grant on a second run', () => {
    denial();
    runApprove(['--denial', ACTION_ID], { home, now: t0, interactive: true, provenance: human, log: () => {}, error: () => {} });
    const out = sink();
    const code = runApprove(['--denial', ACTION_ID], {
      home, now: t0 + 60_000, interactive: true, provenance: human, log: out.write, error: out.write,
    });

    expect(code).toBe(0);
    expect(out.text()).toContain('Already authorised');
    expect(out.text()).toContain('does NOT extend');
    expect(getRetryRow({ hash: HASH, cwd }, { home })!.grant!.approvedAt).toBe(t0);
  });

  it('refuses an unscopeable denial and names the flag that would accept the risk', () => {
    denial({ cwd: null });
    const out = sink();
    const code = runApprove(['--denial', ACTION_ID], {
      home, now: t0, interactive: true, provenance: human, log: out.write, error: out.write,
    });

    expect(code).toBe(1);
    expect(out.text()).toContain('no recorded working directory');
    expect(out.text()).toContain('--any-origin');
    expect(getRetryRow({ id: fingerprintId(HASH, undefined) }, { home })?.grant).toBeUndefined();
  });

  it('--any-origin needs a typed confirmation that names what it hands out', () => {
    denial({ cwd: null });
    const asked: string[] = [];
    const refused = sink();
    const code = runApprove(['--denial', ACTION_ID, '--any-origin'], {
      home,
      now: t0,
      interactive: true, provenance: human,
      log: refused.write,
      error: refused.write,
      confirm: (q) => { asked.push(q); return false; },
    });

    expect(code).toBe(1);
    expect(asked.join('\n')).toContain('ANY local process');
    expect(refused.text()).toContain('Not confirmed');
    expect(getRetryRow({ id: fingerprintId(HASH, undefined) }, { home })?.grant).toBeUndefined();

    const ok = sink();
    expect(runApprove(['--denial', ACTION_ID, '--any-origin'], {
      home, now: t0, interactive: true, provenance: human, log: ok.write, error: ok.write, confirm: () => true,
    })).toBe(0);
    expect(ok.text()).toContain('Scope: ANY directory');
    expect(getRetryRow({ id: fingerprintId(HASH, undefined) }, { home })!.grant!.origin.anyOrigin).toBe(true);
  });

  it('refuses by default during a deny suppression, and names when the silence ends', () => {
    denial();
    recordDenySuppression({ hash: HASH, cwd }, { home, now: t0, suppressionMs: 900_000, via: 'card' });
    const out = sink();
    const code = runApprove(['--denial', ACTION_ID], {
      home, now: t0 + 1_000, interactive: true, provenance: human, log: out.write, error: out.write,
    });

    expect(code).toBe(1);
    expect(out.text()).toContain('You denied this action');
    expect(out.text()).toContain(new Date(t0 + 900_000).toISOString());
    expect(out.text()).toContain('--override-deny');
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();
  });

  it('--override-deny confirms in the operator\'s own words before overruling their Deny', () => {
    denial();
    recordDenySuppression({ hash: HASH, cwd }, { home, now: t0, suppressionMs: 900_000, via: 'card' });
    const asked: string[] = [];
    const refused = sink();
    expect(runApprove(['--denial', ACTION_ID, '--override-deny'], {
      home,
      now: t0 + 1_000,
      interactive: true, provenance: human,
      log: refused.write,
      error: refused.write,
      confirm: (q) => { asked.push(q); return false; },
    })).toBe(1);
    expect(asked.join('\n')).toContain('overriding your OWN deny');
    expect(asked.join('\n')).toContain(new Date(t0).toISOString());
    expect(refused.text()).toContain('the deny stands');
    expect(isDenySuppressed({ hash: HASH, cwd }, { home, now: t0 + 1_000 }).suppressed).toBe(true);

    const ok = sink();
    expect(runApprove(['--denial', ACTION_ID, '--override-deny'], {
      home, now: t0 + 2_000, interactive: true, provenance: human, log: ok.write, error: ok.write, confirm: () => true,
    })).toBe(0);
    expect(getRetryRow({ hash: HASH, cwd }, { home })!.grant!.via).toBe('tty');
    // The silence it overrode is lifted with it — otherwise the very retry
    // just authorised would be muted for the rest of the window.
    expect(isDenySuppressed({ hash: HASH, cwd }, { home, now: t0 + 2_000 }).suppressed).toBe(false);
  });

  it('rejects a --ttl outside the retry bounds instead of silently defaulting it', () => {
    denial();
    const out = sink();
    const code = runApprove(['--denial', ACTION_ID, '--ttl', '120'], {
      home, now: t0, interactive: true, provenance: human, log: out.write, error: out.write,
    });

    expect(code).toBe(1);
    expect(out.text()).toContain('--ttl for a retry must be between');
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();
  });

  it('rejects the widening flags outside --denial rather than silently ignoring them', () => {
    const out = sink();
    expect(runApprove(['--any-origin'], { home, now: t0, interactive: true, provenance: human, log: out.write, error: out.write })).toBe(1);
    expect(out.text()).toContain('only apply to');
  });

  it('reports an unknown actionId instead of granting something adjacent', () => {
    denial();
    const out = sink();
    const code = runApprove(['--denial', 'act-0000000000000fff'], {
      home, now: t0, interactive: true, provenance: human, log: out.write, error: out.write,
    });

    expect(code).toBe(1);
    expect(out.text()).toContain('No headless denial matches');
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();
  });

  // ── An entry id or a call hash is not an action id ──────────────────────

  const NOT_AN_ACTION_ID = [
    'approve --denial takes the action id of a denial, not an entry id or a hash. Nothing was granted.',
    'Run `shieldcortex approve --denial` with no id to see the action ids on file.',
  ];

  function approveRef(ref: string, extra: string[] = []) {
    const out = sink();
    const asked: string[] = [];
    const code = runApprove(['--denial', ref, ...extra], {
      home, now: t0 + 1_000, interactive: true, provenance: human, log: out.write, error: out.write,
      confirm: (q) => { asked.push(q); return true; },
    });
    return { code, lines: out.lines, text: out.text(), asked };
  }

  it.each<[string, (id: string) => string]>([
    ['the entry id', (id) => id],
    ['the full call hash', () => HASH],
    ['the short call hash', () => HASH.slice(0, 12)],
  ])('%s is answered with what --denial takes, before any confirmation, and grants nothing', (_what, pick) => {
    denial();
    recordDenySuppression({ hash: HASH, cwd }, { home, now: t0, suppressionMs: 900_000, via: 'card' });
    const row = getRetryRow({ hash: HASH, cwd }, { home })!;
    const out = approveRef(pick(row.id), ['--any-origin', '--override-deny']);
    expect(out.lines).toEqual(NOT_AN_ACTION_ID);
    expect(out.code).toBe(1);
    expect(out.asked).toEqual([]);
    expect(getRetryRow({ hash: HASH, cwd }, { home })).toEqual(row);
  });

  it('an entry that lists no action id has no exact call record to approve', () => {
    recordDenialFingerprint(
      { hash: HASH, tool: 'Bash', signals: [], redactedSurface: 'Bash: [redacted]', cwd, exactDigest: EXACT },
      { home, now: t0 },
    );
    const row = getRetryRow({ hash: HASH, cwd }, { home })!;
    expect(row.actionIds).toEqual([]);
    const out = approveRef(row.id);
    expect(out.lines).toEqual([NO_EXACT_RECORD_MESSAGE]);
    expect(out.code).toBe(1);
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();
  });

  // ── A live grant without a current exact digest ─────────────────────────

  const UNBOUND: Array<[string, (grant: Record<string, unknown>) => void]> = [
    ['no digest', (g) => { delete g.exactDigest; delete g.exactDigestVersion; }],
    ['a digest of another version', (g) => { g.exactDigestVersion = EXACT_CALL_DIGEST_VERSION - 1; }],
  ];
  function editRow(edit: (row: Record<string, any>) => void): void {
    const file = fencedStateFile(retryControlPath(home));
    const state = JSON.parse(readFileSync(file, 'utf8'));
    edit(state.rows[0]);
    writeFileSync(file, JSON.stringify(state));
  }
  function unboundGrant(edit: (grant: Record<string, unknown>) => void): unknown {
    denial();
    expect(approveRef(ACTION_ID).code).toBe(0);
    editRow((row) => edit(row.grant));
    return getRetryRow({ hash: HASH, cwd }, { home })!.grant;
  }
  function listed(): string {
    const out = sink();
    expect(runApprove(['--denial'], { home, now: t0 + 2_000, interactive: false, log: out.write, error: out.write })).toBe(0);
    return out.text();
  }

  it.each(UNBOUND)('a live grant with %s is listed as not used, and approving the denial replaces it', (_what, edit) => {
    unboundGrant(edit);
    const text = listed();
    expect(text).toContain('needs its own approval');
    expect(text).toContain('(an earlier retry grant on this entry has no exact call record and is not used)');
    expect(text).not.toMatch(/different call|lapsed unspent|retry authorised/);

    const again = approveRef(ACTION_ID);
    expect(again.code).toBe(0);
    expect(again.text).toContain('Authorised ONE retry');
    expect(listed()).toContain('retry authorised');
    const call = { hash: HASH, exactDigest: EXACT, origin: { cwd, tool: 'Bash' } };
    expect(consumeRetryGrant(call, { home, now: t0 + 3_000 })).not.toBeNull();
    expect(consumeRetryGrant(call, { home, now: t0 + 4_000 })).toBeNull();
  });

  it.each(UNBOUND)('beside a live grant with %s the list shows a Deny or an open card first', (_what, edit) => {
    const grant = unboundGrant(edit);
    recordDenySuppression({ hash: HASH, cwd }, { home, now: t0, suppressionMs: 900_000, via: 'card' });
    editRow((row) => { row.grant = grant; });
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toEqual(grant);
    expect(listed()).toContain('silenced for');

    editRow((row) => { delete row.suppression; delete row.grant; });
    expect(claimCardLaunch(
      { hash: HASH, cwd }, { home, now: t0, windowStartMs: t0, windowMs: 900_000, actionId: ACTION_ID },
    ).ok).toBe(true);
    editRow((row) => { row.grant = grant; });
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toEqual(grant);
    expect(listed()).toContain('awaiting a tap');
  });

  it('a card that was answered is not listed as open when its grant has no digest', () => {
    denial();
    const c = claimCardLaunch(
      { hash: HASH, cwd }, { home, now: t0, windowStartMs: t0, windowMs: 900_000, actionId: ACTION_ID },
    );
    expect(grantRetry({ hash: HASH, cwd }, { nonce: c.ok ? c.nonce : '' }, { home, now: t0 }).ok).toBe(true);
    editRow((row) => UNBOUND[0][1](row.grant));
    expect(listed()).toContain('needs its own approval');
    expect(listed()).not.toContain('awaiting a tap');
  });

  it('a card that was answered is not listed as open once its grant was used or ran out', () => {
    denial();
    const c = claimCardLaunch(
      { hash: HASH, cwd }, { home, now: t0, windowStartMs: t0, windowMs: 900_000, actionId: ACTION_ID },
    );
    expect(grantRetry({ hash: HASH, cwd }, { nonce: c.ok ? c.nonce : '' }, { home, now: t0 }).ok).toBe(true);
    expect(getRetryRow({ hash: HASH, cwd }, { home })!.claim!.expiresAt).toBeGreaterThan(t0 + 2_000);

    // Ran out while the card's own time still runs.
    const before = getRetryRow({ hash: HASH, cwd }, { home })!.grant!;
    editRow((row) => { row.grant.ttlMs = 1_000; });
    expect(listed()).toContain('retry grant lapsed unspent');
    expect(listed()).not.toContain('awaiting a tap');

    editRow((row) => { row.grant = before; });
    const call = { hash: HASH, exactDigest: EXACT, origin: { cwd, tool: 'Bash' } };
    expect(consumeRetryGrant(call, { home, now: t0 + 1_500 })).not.toBeNull();
    expect(listed()).toContain('retry spent at');
    expect(listed()).not.toContain('awaiting a tap');
  });

  it('sweeps unspent-expiry notices on the way past — the named non-daemon trigger', () => {
    denial();
    const claim = claimCardLaunch(
      { id: fingerprintId(HASH, canonicaliseCwd(cwd)) },
      { home, now: t0, windowStartMs: t0, windowMs: 900_000, actionId: ACTION_ID },
    );
    expect(claim.ok).toBe(true);
    grantRetry({ hash: HASH, cwd }, { nonce: claim.ok ? claim.nonce : '' }, { home, now: t0, ttlMs: 600_000 });

    const out = sink();
    const code = runApprove([], {
      home, now: t0 + 600_001, interactive: false, log: out.write, error: out.write,
    });

    expect(code).toBe(0);
    expect(out.text()).toContain('expired UNSPENT');
    expect(out.text()).toContain('shieldcortex approve --denial');
  });

  it('leaves an install that never switched retry cards on completely untouched', () => {
    const out = sink();
    const code = runApprove([], { home, now: t0, interactive: false, log: out.write, error: out.write });
    expect(code).toBe(0);
    expect(out.text()).toContain('No pending Action Guard approvals');
    expect(out.text()).not.toContain('headless denial');
    // No store file was created just by looking.
    expect(getRetryRow({ hash: HASH, cwd }, { home })).toBeUndefined();
  });

  it('#378 bare approve points at --denial when fingerprints exist', () => {
    denial();
    const out = sink();
    const code = runApprove([], { home, now: t0, interactive: false, log: out.write, error: out.write });
    expect(code).toBe(0);
    expect(out.text()).toContain('No pending Action Guard approvals');
    expect(out.text()).toMatch(/1 headless denial/);
    expect(out.text()).toContain('shieldcortex approve --denial');
    // Looking still does not grant.
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();
  });

  it('--reauth after expiry grants the same identity; live card refuses TTY', () => {
    denial();
    const live = claimCardLaunch(
      { id: fingerprintId(HASH, canonicaliseCwd(cwd)) },
      { home, now: t0, windowStartMs: t0, windowMs: 900_000, actionId: ACTION_ID },
    );
    expect(live.ok).toBe(true);
    const blocked = sink();
    expect(runApprove(['--denial', ACTION_ID, '--reauth'], {
      home, now: t0 + 1_000, interactive: true, provenance: human, log: blocked.write, error: blocked.write,
    })).toBe(1);
    expect(blocked.text()).toMatch(/live approval card/i);
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeUndefined();

    const after = t0 + 10 * 60 * 1000 + 1;
    const ok = sink();
    expect(runApprove(['--denial', ACTION_ID, '--reauth'], {
      home, now: after, interactive: true, provenance: human, log: ok.write, error: ok.write,
    })).toBe(0);
    expect(getRetryRow({ hash: HASH, cwd }, { home })?.grant).toBeDefined();
  });
});
