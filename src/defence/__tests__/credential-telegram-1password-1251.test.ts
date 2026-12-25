/**
 * #1251 — named detection for Telegram bot tokens and 1Password
 * service-account tokens.
 *
 * Before this, neither format had a provider pattern. Where a generic rule
 * covered the context (an assignment to a name ending in `TOKEN` or `SECRET`
 * or, for 1Password, an `Authorization: Bearer` header), a token was already
 * a high finding and blocked. Where no other rule matched, it gave a generic
 * `high_entropy` finding that does not block, or none. Both now go through the
 * ordinary
 * provider-pattern contract: `api_key`, a named provider, `critical`, blocked
 * under the default config, redacted to `[REDACTED-api_key-<provider>]` unless
 * a wider match covers the token, in which case that match's placeholder is
 * used.
 *
 * Every fixture below is GENERATED at runtime from a fixed character cycle or
 * from an obviously fake JSON object. None is, or was derived from, a real
 * credential, and no token-shaped literal appears in this source file.
 */
import { describe, it, expect } from '@jest/globals';
import {
  scanForCredentials,
  redactCredentials,
  ALL_CREDENTIAL_PATTERNS,
} from '../credential-leak/index.js';

// ── Generated, inert fixtures ──

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

/** A deterministic run over `alphabet` (step 7 is coprime with 64, so every character appears). */
function synth(alphabet: string, length: number, offset = 0): string {
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[(i * 7 + offset) % alphabet.length];
  return out;
}

/** Bot id + `:` + 35-character secret beginning with `A`. */
function telegramToken(id = '1234567890', body = 'A' + synth(B64URL, 34)): string {
  return `${id}:${body}`;
}

/** `ops_` + base64 of a JSON object, the shape of a service-account token. */
function onePasswordToken(): string {
  const payload = {
    signInAddress: 'fixture.example.invalid',
    userAuth: { method: 'FIXTURE', alg: 'FIXTURE', iterations: 1, salt: 'fixture-salt-not-real' },
    email: 'fixture@example.invalid',
    srpX: 'fixture'.repeat(8),
    muk: { alg: 'FIXTURE', ext: true, k: 'fixture'.repeat(6), key_ops: ['encrypt', 'decrypt'], kty: 'oct', kid: 'mp' },
    secretKey: 'FIXTURE-NOT-A-SECRET',
    throttleSecret: { seed: 'fixture', deviceUuid: 'fixture' },
    deviceUuid: 'fixture-device',
  };
  return 'ops_' + Buffer.from(JSON.stringify(payload)).toString('base64');
}

/** `ops_eyJ` + `bodyLength` base64 characters (with `+` and `/`) + padding. */
function onePasswordShaped(bodyLength: number, padding = ''): string {
  return 'ops_eyJ' + synth(B64, bodyLength, 3) + padding;
}

const TG = telegramToken();
const OP = onePasswordToken();

function providersOf(content: string): Array<string | undefined> {
  return scanForCredentials(content).findings.map((f) => f.provider);
}

function findingFor(content: string, provider: string) {
  return scanForCredentials(content).findings.find((f) => f.provider === provider);
}

describe('#1251 fixtures are what they claim to be', () => {
  it('the generated Telegram body is 35 characters, starts with A, and mixes classes', () => {
    const body = TG.split(':')[1];
    expect(body).toHaveLength(35);
    expect(body[0]).toBe('A');
    expect(body).toMatch(/[0-9]/);
    expect(body).toMatch(/[a-z]/);
    expect(body).toMatch(/[_-]/);
  });

  it('the generated 1Password token is ops_ + base64 JSON, long enough to be a real one', () => {
    expect(OP.startsWith('ops_eyJ')).toBe(true);
    expect(OP.length).toBeGreaterThan(300);
    expect(JSON.parse(Buffer.from(OP.slice(4), 'base64').toString('utf8')).signInAddress)
      .toBe('fixture.example.invalid');
  });
});

describe('#1251 provider-pattern and severity contract', () => {
  it.each([
    ['Telegram Bot Token', 'telegram'],
    ['1Password Service Account Token', '1password'],
  ])('%s is a critical, named api_key pattern', (name, provider) => {
    const pattern = ALL_CREDENTIAL_PATTERNS.find((p) => p.name === name);
    expect(pattern).toBeDefined();
    expect(pattern).toEqual(expect.objectContaining({ type: 'api_key', provider, severity: 'critical' }));
    expect(pattern!.confidence).toBeGreaterThanOrEqual(0.9);
    // The scanner loops until the regex stops matching; without `g` it would
    // never advance past the first hit.
    expect(pattern!.regex.flags).toContain('g');
    // Not context-bound: the value's own shape is the evidence.
    expect(pattern!.requiresContext).toBeUndefined();
  });
});

describe('#1251 Telegram bot token', () => {
  it.each([
    ['bare', TG],
    ['in a sentence', `Here is the bot token ${TG} for the alerts channel`],
    ['in a Bot API URL', `https://api.telegram.org/bot${TG}/getMe`],
    ['as an env assignment', `TELEGRAM_BOT_TOKEN=${TG}`],
    ['in JSON', `{"telegram": {"token": "${TG}"}}`],
    ['in single quotes', `token='${TG}'`],
    ['in a code block', '```\n' + TG + '\n```'],
    ['after an escaped newline in raw JSON', JSON.stringify({ text: `Use this token:\n${TG}\nKeep it secure` })],
    ['after an escaped newline and bot in raw JSON', JSON.stringify({ text: `call\nbot${TG}\nnow` })],
    ['after a terminal colour code', `\u001b[32m${TG}\u001b[0m`],
    ['after a URL-encoded equals sign', `https://example.invalid/?q=token%3D${TG}`],
  ])('detects a token %s as critical, blocked telegram api_key', (_ctx, content) => {
    const f = findingFor(content, 'telegram');
    expect(f).toBeDefined();
    expect(f).toEqual(expect.objectContaining({ type: 'api_key', severity: 'critical', action: 'blocked' }));
    // The finding preview is redacted, never the token.
    expect(f!.match).not.toContain(TG.split(':')[1]);
  });

  it.each([
    ['5-digit bot id (lower bound)', '12345'],
    ['16-digit bot id (upper bound)', '1234567890123456'],
  ])('accepts a %s', (_label, id) => {
    expect(providersOf(telegramToken(id))).toContain('telegram');
  });

  it('redacts the whole token to the provider placeholder', () => {
    const out = redactCredentials(`alerts bot ${TG} (rotated monthly)`);
    expect(out).toBe('alerts bot [REDACTED-api_key-telegram] (rotated monthly)');
  });

  it('redacts the token inside a Bot API URL', () => {
    // The entropy net's token runs on through the method path, and redaction
    // takes the union of overlapping ranges, so the path goes too; the wider
    // of the two ranges owns the placeholder (#257). Neither is this
    // pattern's to decide — the assertion is that the token is gone.
    const short = redactCredentials(`curl https://api.telegram.org/bot${TG}/getMe`);
    expect(short).toContain('https://api.telegram.org/bot[REDACTED-api_key-telegram]');
    const longer = redactCredentials(`curl https://api.telegram.org/bot${TG}/sendMessage`);
    for (const out of [short, longer]) {
      expect(out).not.toContain(TG.split(':')[1]);
      expect(out).not.toContain(TG);
    }
  });

  it.each([
    ['env assignment', `TELEGRAM_BOT_TOKEN=${TG}`, 'TELEGRAM_BOT_[REDACTED-env_secret]'],
    ['long Bot API URL', `https://api.telegram.org/bot${TG}/sendMessage`, 'https://api.telegram.org/bot[REDACTED-high_entropy]'],
  ])('a wider match owns the placeholder, and the token is still gone: %s', (_label, content, expected) => {
    expect(findingFor(content, 'telegram')).toEqual(expect.objectContaining({ severity: 'critical', action: 'blocked' }));
    expect(redactCredentials(content)).toBe(expected);
  });

  it('redacts every occurrence', () => {
    const out = redactCredentials(`${TG} and again ${TG}`);
    expect(out).toBe('[REDACTED-api_key-telegram] and again [REDACTED-api_key-telegram]');
  });

  it('reports one telegram finding when a separate number precedes the token', () => {
    // In the separator-collapsed view `Bot 2 <id>:…` reads `Bot2<id>:…`; the
    // leading `2` must not turn the same token into a second finding.
    const findings = scanForCredentials(`Bot 2 ${TG}`).findings.filter((f) => f.provider === 'telegram');
    expect(findings).toHaveLength(1);
    expect(redactCredentials(`Bot 2 ${TG}`)).toBe('Bot 2 [REDACTED-api_key-telegram]');
  });

  describe('near misses are not reported as telegram', () => {
    const body = TG.split(':')[1];
    it.each([
      ['a 34-character secret', telegramToken('1234567890', body.slice(0, 34))],
      ['a 36-character secret (part of a longer token)', telegramToken('1234567890', body + 'x')],
      ['a secret not starting with A', telegramToken('1234567890', 'B' + body.slice(1))],
      ['a 4-digit id', telegramToken('1234', body)],
      ['a 17-digit id', telegramToken('12345678901234567', body)],
      ['a non-numeric id', telegramToken('botname', body)],
      ['a dot instead of the colon', `1234567890.${body}`],
      ['a clock time', 'The deploy ran at 12:34:56 and finished at 12:35:10'],
      ['a numbered prose label', 'Ticket 12345678: Approve the rollout after the review meeting.'],
      ['the redacted form', 'bot token 1234567890:****REDACTED****'],
      ['an all-letter image tag after a number', 'registry.example.invalid/team/build12345678:ApproveEachPendingItemInTheQueueNow'],
      ['an all-letter queue name in an ARN', 'arn:aws:sqs:us-east-1:123456789012:ApproveEachPendingItemInTheQueueNow'],
      ['a 35-letter name after a number', '12345678:ApproveEachPendingItemInTheQueueNow'],
      ['a file:line:Name reference', 'src/generated.ts:12345:AuthenticationServiceProviderFactor x'],
    ])('%s', (_label, content) => {
      expect(providersOf(content)).not.toContain('telegram');
    });

    // One digit is enough, and a name of this exact shape is a disclosed cost:
    // it is blocked although it is not a token. Pinned so a change shows up.
    it.each([
      ['queue name in an ARN', 'arn:aws:sqs:us-east-1:123456789012:'],
      ['file:line:Name reference', 'src/generated.ts:12345:'],
      ['image tag', 'registry.example.invalid/team/build12345678:'],
    ])('known lookalike, still named: %s', (_label, prefix) => {
      const name = 'AuthenticationServiceProviderForV42';
      expect(name).toHaveLength(35);
      expect(providersOf(prefix + name)).toContain('telegram');
    });

    it('the digit may be anywhere in the secret, first or last', () => {
      const letters = 'pproveEachPendingItemInTheQueueNow';
      expect(letters).toHaveLength(34);
      expect(providersOf(telegramToken('1234567890', 'A7' + letters.slice(1)))).toContain('telegram');
      expect(providersOf(telegramToken('1234567890', 'A' + letters.slice(0, 33) + '7'))).toContain('telegram');
    });

    it('a numbered sentence whose letters collapse to the exact token width is not a token', () => {
      // With its spaces collapsed out, this sentence is a numeric id, a colon
      // and exactly 35 letters starting with `A`, then a full stop — the token
      // shape. Prose must not be claimed as a split token.
      const sentence = '12345678: Approve each pending item in the queue now.';
      const collapsedTail = sentence.split(':')[1].replace(/\s+/g, '').replace(/\.$/, '');
      expect(collapsedTail).toHaveLength(35);
      expect(providersOf(sentence)).not.toContain('telegram');
    });
  });
});

describe('#1251 1Password service-account token', () => {
  it.each([
    ['bare', OP],
    ['as an env assignment', `OP_SERVICE_ACCOUNT_TOKEN=${OP}`],
    ['exported and quoted', `export OP_SERVICE_ACCOUNT_TOKEN="${OP}"`],
    ['in JSON', `{"op": {"serviceAccountToken": "${OP}"}}`],
    ['in a sentence', `Use the 1Password service account ${OP} for CI.`],
  ])('detects a token %s as critical, blocked 1password api_key', (_ctx, content) => {
    const f = findingFor(content, '1password');
    expect(f).toBeDefined();
    expect(f).toEqual(expect.objectContaining({ type: 'api_key', severity: 'critical', action: 'blocked' }));
    expect(f!.match).not.toContain(OP.slice(4, 60));
  });

  it('redacts the whole token, base64 padding included, to the provider placeholder', () => {
    const padded = onePasswordShaped(300, '==');
    const out = redactCredentials(`vault access ${padded} (CI only)`);
    expect(out).toBe('vault access [REDACTED-api_key-1password] (CI only)');
  });

  it('redacts the generated JSON-shaped token completely', () => {
    const out = redactCredentials(`vault access ${OP} (CI only)`);
    expect(out).toBe('vault access [REDACTED-api_key-1password] (CI only)');
  });

  it('a quoted env assignment owns the placeholder, and the token is still gone', () => {
    expect(redactCredentials(`export OP_SERVICE_ACCOUNT_TOKEN="${OP}"`)).toBe('export OP_SERVICE_ACCOUNT_[REDACTED-env_secret]');
  });

  it('detects a line-wrapped token (#543 collapsed pass) and redacts the whole span', () => {
    const wrapped = OP.match(/.{1,64}/g)!.join('\n');
    const result = scanForCredentials(`OP token follows\n${wrapped}\nend of paste`);
    const f = result.findings.find((x) => x.provider === '1password');
    expect(f).toEqual(expect.objectContaining({ severity: 'critical', evasion: 'separator_split' }));
    for (const line of wrapped.split('\n')) expect(result.redactedContent).not.toContain(line);
    expect(result.redactedContent).toContain('[REDACTED-api_key-1password]');
    expect(result.redactedContent).toContain('end of paste');
  });

  describe('near misses are not reported as 1password', () => {
    it.each([
      ['a body one character short of the minimum', onePasswordShaped(249)],
      ['ops_ without a base64 JSON body', 'ops_' + synth(B64, 300)],
      ['an ops_ identifier in prose', 'see the ops_runbook_deploy_checklist before release'],
      ['a bare base64 JSON blob without the ops_ prefix', OP.slice(4)],
      ['a different prefix', 'opx_' + OP.slice(4)],
      ['the redacted form', 'OP_SERVICE_ACCOUNT_TOKEN=ops_****REDACTED****'],
    ])('%s', (_label, content) => {
      expect(providersOf(content)).not.toContain('1password');
    });
  });
});
