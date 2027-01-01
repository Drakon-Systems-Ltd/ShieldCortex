import { expect, it } from '@jest/globals';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { exactCallDigest, hashToolCall } from '../defence/iron-dome/action-approvals.js';

const HOOK = fileURLToPath(new URL('../../scripts/pre-tool-hook.mjs', import.meta.url));
const RETRY = new URL('../../dist/defence/iron-dome/retry-control.js', import.meta.url).href;

// Run only the hook. Its host policy/ancestry probes see fixture state, and
// any attempt at outbound notification or launching a child is a harness error.
const ISOLATE = String.raw`
import fs from 'node:fs';
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { join } from 'node:path';

for (const name of ['existsSync', 'lstatSync', 'readFileSync']) {
  const original = fs[name];
  fs[name] = (file, ...args) => {
    if (typeof file === 'string' && (
      /^\/etc\/shieldcortex(?:$|[./])/.test(file) || /^\/proc\/\d+\/(stat|cmdline)$/.test(file)
    )) file = join(process.cwd(), 'fixture-host', file);
    return original(file, ...args);
  };
}
const unexpected = () => {
  console.error('unexpected external fixture IO');
  throw new Error('unexpected external fixture IO');
};
// On non-Linux the ancestry probe uses ps; supply an empty synthetic response.
childProcess.execFileSync = (file) => file === 'ps' ? '' : unexpected();
childProcess.spawn = unexpected;
globalThis.fetch = unexpected;
syncBuiltinESMExports();
`;

type Fingerprint = { tool: string; cwd: string; hash: string; exactDigest: string; sessionKey: string };
type Spend = { origin: { tool: string; cwd: string }; hash: string; exactDigest: string };
type Evidence = { fingerprint?: Fingerprint; spend?: Spend };

it('#1067 projects the OpenClaw bridge tool name but binds the exact call, in the same and resumed sessions', () => {
  const fixture = realpathSync(mkdtempSync(join(tmpdir(), 'sc-hook-retry-1067-')));
  try {
    const config = join(fixture, '.shieldcortex');
    const dist = join(fixture, 'dist');
    const ironDome = join(dist, 'defence', 'iron-dome');
    const preload = join(fixture, 'isolate.mjs');
    mkdirSync(config);
    mkdirSync(ironDome, { recursive: true });
    writeFileSync(preload, ISOLATE);
    writeFileSync(join(config, 'config.json'), JSON.stringify({
      actionGuard: { enabled: true, enforce: true, retryCards: false, notify: { enabled: false } },
    }));
    // Force the approval-tier branch without submitting a dangerous sample.
    writeFileSync(join(ironDome, 'tool-action-guard.js'), `
      export const evaluateToolCall = () => ({
        decision: 'require_approval', severity: 'dangerous', family: 'exec',
        action: 'fixture', reason: 'synthetic approval tier', signals: [],
      });
    `);
    // Keep the real pure identity helpers; record the two store-bound inputs
    // verbatim. The mock cannot mint or spend a grant, or dispatch a card.
    writeFileSync(join(ironDome, 'retry-control.js'), `
      import { appendFileSync } from 'node:fs';
      export { canonicaliseCwd, exactCallDigest, hashToolCall, normaliseRetryControlConfig }
        from ${JSON.stringify(RETRY)};
      export const RETRY_GRANTS_BIND_EXACT_CALL = true;
      const capture = (row) => appendFileSync(process.env.FIXTURE_EVIDENCE, JSON.stringify(row) + '\\n');
      export function recordDenialFingerprint(fingerprint) { capture({ fingerprint }); return { ok: true }; }
      export function consumeRetryGrant(spend) { capture({ spend }); return null; }
      const unused = () => { console.error('unexpected retry store operation'); };
      export const claimCardLaunch = unused, releaseCardLaunch = unused, buildRetryCardParams = unused,
        pruneRetryControl = unused, drainLostActionIds = unused, formatBudgetExhaustedNotice = unused,
        formatUnspentExpiryNotice = unused;
    `);

    const tool = 'mcp__openclaw__exec';
    const input = { command: 'true', title: 'Local retry fixture' };
    function runHook(label: string, sessionId: string, harnessTool = tool) {
      const evidencePath = join(fixture, `${label}.jsonl`);
      const { error, status, signal, stderr, stdout } = spawnSync(process.execPath, ['--import', preload, HOOK], {
        cwd: fixture,
        env: {
          HOME: fixture, USERPROFILE: fixture, TMPDIR: fixture, TMP: fixture, TEMP: fixture,
          SHIELDCORTEX_CONFIG_DIR: config, SHIELDCORTEX_AUDIT_DIR: join(config, 'audit'),
          SHIELDCORTEX_DIST_ROOT: dist, SHIELDCORTEX_PROTECTED_ROOT: join(fixture, 'fixture-host'),
          SHIELDCORTEX_SESSION_SALT: 'a'.repeat(64), FIXTURE_EVIDENCE: evidencePath,
        },
        input: JSON.stringify({
          hook_event_name: 'PreToolUse', permission_mode: 'dontAsk',
          session_id: sessionId, cwd: fixture, tool_name: harnessTool, tool_input: input,
        }),
        encoding: 'utf8',
        timeout: 2_000,
      });
      if (error || status !== 0) throw new Error(`${label}: hook process failed (${signal ?? status}): ${error ?? stderr}`);
      expect(stderr).not.toMatch(/hook error|guard unavailable|unexpected (external fixture IO|retry store operation)/i);
      expect(JSON.parse(stdout).hookSpecificOutput.permissionDecision).toBe('deny');
      const evidence = readFileSync(evidencePath, 'utf8').trim().split('\n').map((line): Evidence => JSON.parse(line));
      expect(evidence).toHaveLength(2);
      const [probe, denial] = evidence;
      expect(probe.spend).toBeDefined();
      expect(denial.fingerprint).toBeDefined();
      return { spend: probe.spend!, fingerprint: denial.fingerprint! };
    }

    const original = runHook('original', 'fixture-session-1');
    const same = runHook('same-session', 'fixture-session-1');
    const resumed = runHook('resumed', 'fixture-session-2');
    expect(original.fingerprint.sessionKey).toMatch(/^sc-[a-f0-9]{16}$/);
    expect(same.fingerprint.sessionKey).toBe(original.fingerprint.sessionKey);
    expect(resumed.fingerprint.sessionKey).toMatch(/^sc-[a-f0-9]{16}$/);
    expect(resumed.fingerprint.sessionKey).not.toBe(original.fingerprint.sessionKey);

    const call = { hash: hashToolCall(tool, input), exactDigest: exactCallDigest(tool, input) };
    for (const { spend, fingerprint } of [original, same, resumed]) {
      expect(spend).toMatchObject({ ...call, origin: { cwd: fixture, tool: 'tool' } });
      expect(fingerprint).toMatchObject({ ...call, cwd: fixture });
    }
    // Both the spend origin and the stored name use the projected label 'tool'
    // (#1214). The exact bridge name stays bound through the hash and exact
    // digest checked above.
    // Session labels are diagnostic, not approval proof.
    expect({
      original: original.fingerprint.tool,
      sameSession: same.fingerprint.tool,
      resumed: resumed.fingerprint.tool,
    }).toEqual({ original: 'tool', sameSession: 'tool', resumed: 'tool' });

    const unknown = runHook('unknown', 'fixture-session-1', 'LocalFixtureTool');
    expect(unknown.fingerprint.tool).toBe('tool');
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});
