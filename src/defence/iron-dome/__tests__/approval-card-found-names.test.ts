/**
 * A person who is asked sees every name the guard found: those in `signals`, then
 * those only on its record (`extraSignals`). The WHAT is chosen by `signals` alone.
 * Nothing here is run.
 */
import { describe, expect, it } from '@jest/globals';
import {
  buildApprovalCard, buildTemplateApprovalCard, describeFinding, describeFound, describeSignal, describeSignals, type ApprovalCardInput,
} from '../approval-card.js';
import { buildCardFields } from '../openclaw-approval-channel.js';
import { requestOperatorApproval, formatOperatorNotification, type OperatorNotification } from '../operator-notify.js';
import { buildRetryCardFields, buildRetryCardParams } from '../retry-control.js';
import { createWebhookNotifyChannel } from '../webhook-notify-channel.js';
import { judge } from './fixtures/redirection-checks.js';
import { PUSH, TEARDOWN } from './fixtures/redirection-quotes.js';

const DESTROYS = describeSignal('destroy-data-or-infra');
const PUSHES = describeSignal('git-force-push');
const BUILDERS = [['interactive', buildApprovalCard], ['webhook', buildTemplateApprovalCard]] as const;
const ORDERS = [`>log ${PUSH}; ${TEARDOWN}`, `${TEARDOWN}; >log ${PUSH}`];

const input = (command: string): ApprovalCardInput => {
  const v = judge(command);
  return { tool: 'Bash', input: { command }, signals: v.signals, extraSignals: v.extraSignals, plane: 'claude-code', host: 'box' };
};
const without = ({ extraSignals: _extra, ...rest }: ApprovalCardInput): ApprovalCardInput => rest;

describe.each(BUILDERS)('the %s card', (_name, build) => {
  it.each(ORDERS)('names every find: %s', command => {
    const given = input(command);
    expect([given.signals, given.extraSignals]).toEqual([['destroy-data-or-infra'], ['git-force-push']]);
    const card = build(given);
    expect(card.reason).toBe(`${DESTROYS}; ${PUSHES}`);
    // The WHAT and the WHO are those of the names in `signals`.
    const { phone, ...lines } = card;
    const { phone: _less, ...fewer } = build(without(given));
    expect({ ...lines, reason: DESTROYS }).toEqual(fewer);
    if (phone) for (const id of ['destroy-data-or-infra', 'git-force-push']) expect(phone.findings).toContain(describeFinding(id));
  });

  it('is the same without names on the record', () => {
    for (const command of [`${PUSH}; ${TEARDOWN}`, TEARDOWN, 'sudo true', 'cat ~/.ssh/config', 'ls']) {
      const given = input(command);
      expect(given.extraSignals).toBeUndefined();
      const card = build(without(given));
      expect(card.reason).toBe(describeSignals(given.signals));
      for (const extraSignals of [undefined, [], given.signals]) expect(build({ ...given, extraSignals })).toEqual(card);
    }
  });

  it('says a reason once, and puts the vetting reasons where they were', () => {
    const given = { ...input(ORDERS[0]!), extraSignals: ['git-force-push', 'destroy-data-or-infra', 'git-force-push'] };
    expect(build(given).reason).toBe(`${DESTROYS}; ${PUSHES}`);
    const vetted = build({ ...given, extraReasons: ['A finding'], vettingKinds: ['advisory'] }).reason;
    expect(vetted).toBe(build === buildApprovalCard ? `A finding; ${DESTROYS}; ${PUSHES}` : `${DESTROYS}; ${PUSHES}; ${describeSignal('package-advisory')}`);
  });
});

describe('the reasons', () => {
  it('of `signals` come first, also before one that ranks higher', () => {
    expect(describeFound(['reviewed-script'], ['external-egress'])).toBe(`${describeSignal('reviewed-script')}; ${describeSignal('external-egress')}`);
    expect(describeFound([], ['git-force-push'])).toBe(PUSHES);
    expect(describeFound([], [])).toBe(describeSignals([]));
    expect(describeFound(['git-force-push'], 'x' as never)).toBe(PUSHES);
  });

  it('keep the wording of the card for `signals`', () => {
    const given: ApprovalCardInput = { ...input('grep "touch config.json" notes.md'), signals: ['touch-guard-config'], extraSignals: ['touch-guard-config', 'git-force-push'] };
    expect(buildApprovalCard(given).reason).toBe(`${buildApprovalCard(without(given)).reason}; ${PUSHES}`);
  });
});

describe('the messages without a card', () => {
  const notification = async (extraSignals?: string[], event?: 'denied_no_prompt_surface'): Promise<OperatorNotification> => {
    let sent: unknown;
    await requestOperatorApproval({
      hash: 'a'.repeat(64), tool: 'Bash', command: 'x', signals: ['destroy-data-or-infra'], severity: 'dangerous', reason: 'r',
      ...(extraSignals ? { extraSignals } : {}), ...(event ? { event } : {}),
    }, { channel: { name: 'test', send: async n => { sent = n; return { delivered: true }; } } });
    return sent as OperatorNotification;
  };

  it('name every find', async () => {
    const n = await notification(['destroy-data-or-infra', 'git-force-push']);
    expect(formatOperatorNotification(n)).toContain('Tripped:   destroy-data-or-infra, git-force-push\n');
    expect(buildCardFields(n).description).toBe('x\nTripped: destroy-data-or-infra, git-force-push (dangerous)');
    const redacted = { ...n, command: 'Bash: [redacted action surface] fields=command' };
    expect(buildCardFields(redacted).description).toContain(`Why: ${DESTROYS}`);
    expect(buildCardFields(redacted).description).toContain(PUSHES);
    expect(formatOperatorNotification(await notification(['git-force-push'], 'denied_no_prompt_surface'))).toContain('destroy-data-or-infra, git-force-push\n');
  });

  it('are the same without names on the record', async () => {
    const plain = await notification();
    expect('extraSignals' in plain).toBe(false);
    expect(await notification([])).toEqual(plain);
    expect(formatOperatorNotification(plain)).toContain('Tripped:   destroy-data-or-infra\n');
    expect(buildCardFields(plain).description).toBe('x\nTripped: destroy-data-or-infra (dangerous)');
  });
});

describe('the webhook card', () => {
  const LONG = ['redacted-signal', 'opaque-command-substitution', 'fallback-scan', 'package-check-unavailable', 'external-egress', 'git-force-push', 'destroy-data-or-infra', 'modify-scheduler'];
  const why = async (signals: string[], extraSignals: string[]): Promise<string> => {
    let body = '';
    const channel = createWebhookNotifyChannel({
      url: 'https://example.invalid/', fetchImpl: (async (_url: unknown, init: { body: string }) => { body = init.body; return { ok: true }; }) as unknown as typeof fetch,
    });
    const card = buildTemplateApprovalCard({ tool: 'Bash', input: { command: 'ls' }, signals, extraSignals, plane: 'claude-code', host: 'box' });
    await requestOperatorApproval({ hash: 'a'.repeat(64), tool: 'Bash', command: 'x', signals, extraSignals, severity: 'dangerous', reason: 'r', card }, { channel });
    return (JSON.parse(body) as { card: { why: string } }).card.why;
  };

  it('shows with `…` that a reason has no room, and only then', async () => {
    const seen = new Set<boolean>();
    for (let from = 0; from < LONG.length; from += 1) for (let count = 2; count <= LONG.length; count += 1) {
      const names = Array.from({ length: count }, (_, n) => LONG[(from + n) % LONG.length]!);
      const shown = await why(names.slice(0, 1), names.slice(1));
      const all = names.every(name => shown.includes(describeSignal(name)));
      expect([names, shown.includes('…')]).toEqual([names, !all]);
      seen.add(all);
    }
    expect(seen.size).toBe(2);
  });

  it('shows only whole reasons, and `…`', async () => {
    const names = [...LONG, 'privilege-escalation'];
    const whole = [...names.map(describeSignal), '…'];
    for (let from = 0; from < names.length; from += 1) for (let count = 1; count <= names.length; count += 1) {
      const given = Array.from({ length: count }, (_, n) => names[(from + n) % names.length]!);
      const shown = await why(given.slice(0, 1), given.slice(1));
      expect(shown.length).toBeLessThanOrEqual(240);
      expect([given, shown.split('; ').filter(part => !whole.includes(part))]).toEqual([given, []]);
    }
  });
});

describe('the retry card', () => {
  const base = { tool: 'Bash', signals: ['destroy-data-or-infra'], redactedSurface: 'Bash: [redacted]', cwd: '/srv/jobs/a', ttlMs: 900_000 };
  const TRUST = 'held headless — Approve = ONE retry (15m, jobs/a)';

  it('names every find behind the text about the retry', () => {
    const card = buildRetryCardFields({ ...base, extraSignals: ['git-force-push', 'destroy-data-or-infra'] });
    expect(card).toEqual({
      title: 'Approve once? Bash · destroy-data-or-infra', surfaceWithheld: false, surfaceTruncated: false,
      description: `${TRUST} · destroy-data-or-infra, git-force-push · Bash: [redacted]`,
    });
    expect(buildRetryCardParams({ ...base, extraSignals: ['git-force-push'] }).description).toBe(card.description);
  });

  it('keeps its length, and whole names', () => {
    const extraSignals = Array.from({ length: 25 }, (_, n) => `some-rule-name-${n}`);
    const { description } = buildRetryCardFields({ ...base, extraSignals });
    expect(description.length).toBeLessThanOrEqual(256);
    expect(description.startsWith(`${TRUST} · destroy-data-or-infra, some-rule-name-0, `)).toBe(true);
    const names = description.split(' · ')[1]!.split(', ');
    expect(names.at(-1)).toBe('…');
    expect(names.slice(1, -1).every(name => extraSignals.includes(name))).toBe(true);
  });

  it('shows with `…` that a name has no room, and only then', () => {
    const cwd = '/srv/' + 'a'.repeat(60);
    const seen = new Set<boolean>();
    for (const cronIntervalMs of [undefined, 86_400_000]) for (let count = 1; count <= 25; count += 1) for (const length of [1, 9, 20, 40]) {
      const extraSignals = Array.from({ length: count }, (_, n) => `${n}-`.padEnd(length, 'x'));
      // A withheld command: the names are the last thing in the description.
      const { description } = buildRetryCardFields({ ...base, signals: ['secret-egress'], extraSignals, cwd, cronIntervalMs });
      const shown = description.slice(description.indexOf('secret-egress')).split(', ');
      const all = ['secret-egress', ...extraSignals].every(name => shown.includes(name));
      expect(description.length).toBeLessThanOrEqual(256);
      expect(shown.at(-1) === '…').toBe(!all);
      expect(shown.filter(name => name !== '…' && name !== 'secret-egress' && !extraSignals.includes(name))).toEqual([]);
      seen.add(all);
    }
    expect(seen.size).toBe(2);
  });

  it('is the same without names on the record', () => {
    for (const extraSignals of [undefined, []]) expect(buildRetryCardFields({ ...base, extraSignals })).toEqual(buildRetryCardFields(base));
    expect(buildRetryCardFields(base).description).toBe(`${TRUST} · Bash: [redacted]`);
  });
});
