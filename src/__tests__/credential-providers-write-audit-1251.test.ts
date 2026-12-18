/**
 * #1251 — the Telegram bot token and 1Password service-account token patterns
 * reach the paths that already consume the credential scanner, with no change
 * to those paths:
 *
 *   - write path: the UserPromptSubmit capture sanitiser
 *     (`scripts/lib/capture-prompt.mjs`) redacts before the prompt is written
 *     to `session_events`. The persisted row is read back, not only the
 *     sanitiser's return value.
 *   - memory audit: fixture memory files inside the discovery window
 *     (isolated home and cwd, default file-count and size caps) are reported
 *     as critical credential leaks, by provider, with redacted evidence.
 *
 * Not covered, and not claimed: the issue also reports an archived memory
 * file missing from audit output. Its cause is unproven, and discovery (roots,
 * depth, caps) is untouched by this change. The legacy `scanMemories()` entry
 * point reads the real home directory, so it is not driven here; it consumes
 * the same pipeline credential scan as `scanMemoryFilesDetailed`.
 *
 * Every fixture is generated at runtime; none is, or was derived from, a real
 * credential.
 */
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'fs';
import { dirname, join } from 'path';
import { tmpdir } from 'os';
import { closeDatabase, getDatabase, initDatabase } from '../database/init.js';
import { discoverMemoryFiles, scanMemoryFilesDetailed } from '../audit/memory-scanner.js';
// @ts-expect-error — JS module with no .d.ts
import { recordSessionEvent } from '../../scripts/lib/session-capture.mjs';
// @ts-expect-error — JS module with no .d.ts
import * as captureMod from '../../scripts/lib/capture-prompt.mjs';

const { captureForSessionEvent, __resetCacheForTests } = captureMod as {
  captureForSessionEvent: (text: string) => Promise<{
    redactedText: string;
    sensitivity: string;
    findings: Array<{ provider?: string; severity: string; type: string }>;
    redactedCount: number;
  }>;
  __resetCacheForTests: () => void;
};

// ── Generated, inert fixtures ──

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function synth(alphabet: string, length: number, offset = 0): string {
  let out = '';
  for (let i = 0; i < length; i++) out += alphabet[(i * 7 + offset) % alphabet.length];
  return out;
}

const TG = '1234567890:A' + synth(B64URL, 34);
const TG_SECRET = TG.split(':')[1];
const OP = 'ops_' + Buffer.from(JSON.stringify({
  signInAddress: 'fixture.example.invalid',
  email: 'fixture@example.invalid',
  secretKey: 'FIXTURE-NOT-A-SECRET',
  padding: 'fixture-only-'.repeat(20),
})).toString('base64');

function quietInitDatabase(): void {
  const consoleError = jest.spyOn(console, 'error').mockImplementation(() => undefined);
  initDatabase(':memory:');
  consoleError.mockRestore();
}

describe('#1251 write path: prompt capture redacts before session_events', () => {
  beforeEach(() => {
    __resetCacheForTests();
    closeDatabase();
    quietInitDatabase();
  });

  afterEach(() => {
    closeDatabase();
    __resetCacheForTests();
  });

  it('stores the prompt with both tokens replaced by their provider placeholders', async () => {
    const raw = `alerts bot ${TG} and CI vault ${OP} - wire both into the deploy job`;
    const result = await captureForSessionEvent(raw);

    expect(result.redactedText).toBe(
      'alerts bot [REDACTED-api_key-telegram] and CI vault [REDACTED-api_key-1password] - wire both into the deploy job',
    );
    const named = result.findings.filter((f) => f.provider === 'telegram' || f.provider === '1password');
    expect(named.map((f) => f.provider).sort()).toEqual(['1password', 'telegram']);
    expect(named.every((f) => f.severity === 'critical' && f.type === 'api_key')).toBe(true);
    expect(['CONFIDENTIAL', 'RESTRICTED']).toContain(result.sensitivity);

    const db = getDatabase();
    const id = recordSessionEvent(db, {
      session_id: 'sc-1251',
      ts: '2026-01-01T00:00:00Z',
      kind: 'prompt',
      actor: 'user',
      payload: { text: result.redactedText },
      sensitivity_level: result.sensitivity,
    });
    const row = db.prepare('SELECT payload FROM session_events WHERE id = ?').get(id) as { payload: string };
    expect(row.payload).not.toContain(TG_SECRET);
    expect(row.payload).not.toContain(OP.slice(4, 80));
    expect(JSON.parse(row.payload)).toEqual({ text: result.redactedText });
  });
});

describe('#1251 memory audit: in-window memory files are reported by provider', () => {
  let root: string;
  let home: string;
  let cwd: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'shieldcortex-1251-audit-'));
    home = join(root, 'home');
    cwd = join(root, 'project');
    mkdirSync(home, { recursive: true });
    mkdirSync(cwd, { recursive: true });
    quietInitDatabase();
  });

  afterEach(() => {
    closeDatabase();
    rmSync(root, { recursive: true, force: true });
  });

  function write(path: string, content: string): void {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, content);
  }

  it('reports a Telegram token and a 1Password token as critical credential leaks', () => {
    const tgFile = join(home, '.claude', 'projects', 'fixture-project', 'memory', 'alerts-bot.md');
    const opFile = join(cwd, '.claude', 'memories', 'ci-vault.md');
    const cleanFile = join(cwd, '.claude', 'memories', 'clean.md');
    write(tgFile, `# Alerts bot\n\nThe alerts bot token is ${TG} (fixture).\n`);
    write(opFile, `CI reads OP_SERVICE_ACCOUNT_TOKEN=${OP}\n`);
    write(cleanFile, 'Project preference: run the focused suite before release.\n');

    // In the scan window: discovered under the default caps.
    const discovered = discoverMemoryFiles({ homeDir: home, cwd }).map((f) => f.path);
    expect(discovered).toEqual(expect.arrayContaining([tgFile, opFile, cleanFile]));

    const result = scanMemoryFilesDetailed({ homeDir: home, cwd });
    const byPath = new Map(result.files.map((f) => [f.path, f]));

    for (const [file, provider, secret] of [
      [tgFile, 'telegram', TG_SECRET],
      [opFile, '1password', OP.slice(4, 80)],
    ] as const) {
      const record = byPath.get(file);
      expect(record).toEqual(expect.objectContaining({ firewallResult: 'BLOCK', risk: 'CRITICAL' }));
      const leak = record!.findings.find((f) => f.title === `Credential leaked in memory: ${provider}`);
      expect(leak).toEqual(expect.objectContaining({ scanner: 'memory', severity: 'critical' }));
      // Findings and evidence carry the redacted preview, never the token.
      expect(JSON.stringify(record!.findings)).not.toContain(secret);
      expect(JSON.stringify(record!.evidence)).not.toContain(secret);
    }

    expect(byPath.get(cleanFile)).toEqual(expect.objectContaining({ firewallResult: 'ALLOW', risk: 'SAFE' }));
    expect(result.summary).toEqual(expect.objectContaining({ total: 3, critical: 2 }));
  });
});
