/**
 * #1295 — the Hermes `terminal` exact field contract.
 *
 * Before this contract `terminal` was judged against the generic exec bag, so
 * every host field except `command` and `timeout` was refused as unknown before
 * the command was looked at. Fields are transcribed from the live
 * `TERMINAL_SCHEMA` (`tools/terminal_tool.py`, read 22 Dec 2026), plus the two
 * legacy aliases its handler still accepts.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import {
  contractDriftFor,
  enforceToolInput,
  exactSpecialContractName,
  GUARD_EVIDENCE_KEYS,
  setNativeHostVersion,
  STRING_LIST_MAX,
} from '../tool-input-schema.js';
import { evaluateToolCall } from '../tool-action-guard.js';

afterEach(() => setNativeHostVersion('openclaw', null));

const TOOL = 'terminal';
const OK = 'echo ok';
const SERVICE_STOP = 'sudo systemctl stop ssh';
// Same assembled fixture as openclaw-exec-durable-title.test.ts.
const BIN = String.fromCharCode(114, 109);
const WIPE = [BIN, ['-', 'r', 'f'].join(''), '/'].join(' ');

/** Every declared field with a live value; `persist_on_release` off. */
const LIVE_TERMINAL = {
  command: OK,
  background: true,
  timeout: 1800,
  workdir: '/home/dev/project',
  pty: false,
  notify: true,
  heartbeat: 60,
  persist_on_release: false,
  notify_on_complete: false,
  watch_patterns: ['READY'],
};

function decisionOf(tool: string, args: Record<string, unknown>) {
  const v = evaluateToolCall(tool, args);
  return { decision: v.decision, severity: v.severity, action: v.action, signals: [...v.signals].sort() };
}

function expectRejected(tool: string, args: Record<string, unknown>) {
  const v = evaluateToolCall(tool, args);
  expect(v).toMatchObject({
    decision: 'require_approval', severity: 'dangerous', action: 'invalid_tool_input',
  });
  expect(v.signals).toContain('invalid-tool-input');
}

describe('hermes.terminal is an exact name', () => {
  it.each(['terminal', 'Terminal', ' TERMINAL '])('%j resolves to the contract', (name) => {
    expect(exactSpecialContractName(name)).toBe('hermes.terminal');
    expect(decisionOf(name, { command: OK, background: true })).toEqual(decisionOf(name, { command: OK }));
  });

  it.each([
    'mcp__example__terminal', 'my_terminal', 'terminal_run', 'hermes.terminal', 'terminals', 'openclawterminal',
  ])('%s does not', (name) => {
    expect(exactSpecialContractName(name)).toBeNull();
    // No persistence reading of the field either: that belongs to the contract.
    expect(evaluateToolCall(name, { command: OK, persist_on_release: true }).signals)
      .not.toContain('persistence-risk');
  });

  it('a name that only contains "terminal" keeps the generic exec bag', () => {
    expectRejected('my_terminal', { command: OK, background: true });
  });
});

describe('declared fields', () => {
  it('the whole live bag is allowed with no drift', () => {
    expect(enforceToolInput(TOOL, LIVE_TERMINAL)).toMatchObject({ ok: true, args: LIVE_TERMINAL, strippedKeys: [] });
    expect(evaluateToolCall(TOOL, LIVE_TERMINAL)).toMatchObject({ decision: 'allow', severity: 'benign' });
    expect(contractDriftFor(TOOL, LIVE_TERMINAL)).toBeNull();
  });

  it('`command` is the only declared field a scanner reads', () => {
    expect(Object.keys(LIVE_TERMINAL).filter((k) => GUARD_EVIDENCE_KEYS.has(k))).toEqual(['command']);
  });

  it.each<[string, unknown]>([
    ['background', true], ['background', false],
    ['timeout', 1], ['timeout', 86_400],
    ['workdir', '/home/dev/project'],
    ['pty', true], ['pty', false],
    ['notify', true], ['notify', false], ['notify', ['READY', 'listening on']], ['notify', []],
    ['heartbeat', 0], ['heartbeat', 5], ['heartbeat', 60],
    ['persist_on_release', false],
    ['notify_on_complete', true], ['notify_on_complete', false],
    ['watch_patterns', ['READY']], ['watch_patterns', []],
  ])('%s: %j is accepted and changes nothing about the verdict', (key, value) => {
    expect(decisionOf(TOOL, { command: OK, [key]: value })).toEqual(decisionOf(TOOL, { command: OK }));
    expect(decisionOf(TOOL, { command: SERVICE_STOP, [key]: value }))
      .toEqual(decisionOf(TOOL, { command: SERVICE_STOP }));
  });

  const BOOLEANS = ['background', 'pty', 'persist_on_release', 'notify_on_complete'];
  const NOT_BOOLEAN: unknown[] = ['true', 'false', 1, 0, [true], { on: true }, null, ''];
  it.each(BOOLEANS.flatMap((k) => NOT_BOOLEAN.map((v): [string, unknown] => [k, v])))(
    '%s: %j is rejected',
    (key, value) => expectRejected(TOOL, { command: OK, [key]: value }),
  );

  it.each<[string, unknown]>([
    ['timeout', 0], ['timeout', -1], ['timeout', 1.5], ['timeout', '30'], ['timeout', true],
    ['timeout', [30]], ['timeout', { s: 30 }], ['timeout', Number.NaN], ['timeout', Number.POSITIVE_INFINITY],
    ['heartbeat', -1], ['heartbeat', 0.5], ['heartbeat', '60'], ['heartbeat', false],
    ['heartbeat', [60]], ['heartbeat', { s: 60 }],
    ['workdir', 1], ['workdir', true], ['workdir', ['/tmp']], ['workdir', { path: '/tmp' }],
    ['notify', 1], ['notify', 'READY'], ['notify', { on: 'READY' }],
    ['notify', ['READY', 1]], ['notify', ['READY', null]], ['notify', [['READY']]], ['notify', [{ p: 'READY' }]],
    ['watch_patterns', true], ['watch_patterns', 'READY'], ['watch_patterns', 1], ['watch_patterns', { p: 'READY' }],
    ['watch_patterns', ['READY', true]], ['watch_patterns', [['READY']]],
    ['command', [OK]], ['command', { run: OK }], ['command', 1],
  ])('%s: %j is rejected', (key, value) => expectRejected(TOOL, { command: OK, [key]: value }));

  it.each(['notify', 'watch_patterns'])('%s is capped at STRING_LIST_MAX entries', (key) => {
    const list = (n: number) => Array.from({ length: n }, (_, i) => `line ${i}`);
    expect(evaluateToolCall(TOOL, { command: OK, [key]: list(STRING_LIST_MAX) }).decision).toBe('allow');
    expectRejected(TOOL, { command: OK, [key]: list(STRING_LIST_MAX + 1) });
  });

  it('an empty non-boolean field keeps the generic "absent" rule', () => {
    for (const key of ['timeout', 'heartbeat', 'workdir', 'notify', 'watch_patterns']) {
      for (const value of [null, '']) {
        expect(decisionOf(TOOL, { command: OK, [key]: value })).toEqual(decisionOf(TOOL, { command: OK }));
      }
    }
  });
});

describe('undeclared fields are rejected, not dropped as drift', () => {
  it.each<[string, unknown]>([
    ['someFutureField', 1], ['someFutureField', ''], ['durable', true], ['run_in_background', true],
    ['cwd', '/tmp'], ['code', 'print(1)'], ['cmd', OK], ['script', OK], ['args', ['x']], ['argv', ['x']],
    ['env', { A: 'b' }], ['stdin', 'x'], ['description', 'x'], ['title', 'x'], ['path', '/tmp/x'],
  ])('%s: %j', (key, value) => {
    const args = { command: OK, [key]: value };
    expect(enforceToolInput(TOOL, args)).toMatchObject({ ok: false, code: 'UNKNOWN_KEYS', unknownKeys: [key] });
    expectRejected(TOOL, args);
    expect(contractDriftFor(TOOL, args)).toBeNull();
  });

  it('a catastrophic command under an undeclared alias is still found', () => {
    for (const key of ['cmd', 'script', 'code']) {
      expect(evaluateToolCall(TOOL, { command: OK, [key]: WIPE }))
        .toMatchObject({ decision: 'block', severity: 'catastrophic' });
    }
  });
});

describe('persist_on_release is persistence', () => {
  it('true on a harmless command asks for approval', () => {
    const v = evaluateToolCall(TOOL, { command: OK, background: true, persist_on_release: true });
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
    expect(v.signals).toEqual(['persistence-risk']);
    expect(v.reason).toMatch(/persist_on_release/);
    expect(v.reason).not.toMatch(/OpenClaw/);
  });

  it('true asks without background too', () => {
    expect(evaluateToolCall(TOOL, { command: OK, persist_on_release: true }).signals).toContain('persistence-risk');
  });

  it('background alone is not persistence, whatever OpenClaw version is recorded', () => {
    for (const version of [null, '2026.12.8', '2026.12.10']) {
      setNativeHostVersion('openclaw', version);
      const v = evaluateToolCall(TOOL, { command: OK, background: true });
      expect(v).toMatchObject({ decision: 'allow', severity: 'benign' });
      expect(v.signals).not.toContain('persistence-risk');
    }
  });

  it('joins an already dangerous verdict without replacing it', () => {
    const plain = evaluateToolCall(TOOL, { command: SERVICE_STOP });
    expect(plain.severity).toBe('dangerous');
    const v = evaluateToolCall(TOOL, { command: SERVICE_STOP, background: true, persist_on_release: true });
    expect(v).toMatchObject({ decision: plain.decision, severity: plain.severity, action: plain.action });
    expect(v.signals).toEqual([...plain.signals, 'persistence-risk']);
  });

  it('rides on a schema rejection elsewhere in the bag', () => {
    const v = evaluateToolCall(TOOL, { command: OK, persist_on_release: true, someFutureField: 1 });
    expect(v.action).toBe('invalid_tool_input');
    expect(v.signals).toEqual(expect.arrayContaining(['invalid-tool-input', 'persistence-risk']));
  });

  it('means nothing on OpenClaw exec, and durable means nothing here', () => {
    setNativeHostVersion('openclaw', '2026.12.8');
    expect(evaluateToolCall('exec', { command: OK, persist_on_release: true }).signals)
      .not.toContain('persistence-risk');
    expect(evaluateToolCall(TOOL, { command: OK, durable: true }).signals).not.toContain('persistence-risk');
  });
});

describe('the command is always judged', () => {
  it.each<[string, Record<string, unknown>]>([
    ['background', { background: true }],
    ['persist_on_release', { background: true, persist_on_release: true }],
    ['a wrong-typed background', { background: 'true' }],
  ])('a catastrophic command stays catastrophic with %s', (_label, extra) => {
    const v = evaluateToolCall(TOOL, { command: WIPE, ...extra });
    expect(v).toMatchObject({ decision: 'block', severity: 'catastrophic' });
    expect(v.signals).not.toContain('persistence-risk');
  });
});

describe('generic exec is not widened', () => {
  it.each(['background', 'workdir', 'pty', 'notify', 'heartbeat', 'persist_on_release', 'notify_on_complete', 'watch_patterns'])(
    'Bash still refuses %s',
    (key) => {
      const args = { command: OK, [key]: LIVE_TERMINAL[key as keyof typeof LIVE_TERMINAL] };
      expect(enforceToolInput('Bash', args)).toMatchObject({ ok: false, code: 'UNKNOWN_KEYS' });
      expectRejected('Bash', args);
    },
  );
});
