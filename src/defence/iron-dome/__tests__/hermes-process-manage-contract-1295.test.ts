/**
 * #1295 round 2 — the Hermes `process_manage` contract.
 *
 * Without it the name matched the exec word `process`, so every call was
 * refused as unknown, `{action:'list'}` included. Fields and verbs are
 * transcribed from the live `PROCESS_SCHEMA` (`tools/process_manage_tool.py`,
 * read 22 Dec 2026). The verdict code is shared with OpenClaw's `process`
 * (openclaw-process-contract-524.test.ts).
 */
import { describe, expect, it } from '@jest/globals';
import {
  contractDriftFor,
  enforceToolInput,
  exactSpecialContractName,
  schemaFamilyForTool,
} from '../tool-input-schema.js';
import { evaluateToolCall, isGuardSelfProtectionVerdict } from '../tool-action-guard.js';
import { describeAction, describeSignal } from '../approval-card.js';
import { TAP_ELIGIBLE_SIGNALS, tapTerminalOnlyReason } from '../tap-eligibility.js';

const TOOL = 'process_manage';
const ID = 'proc_4dae56ca81f6';
// Same assembled fixtures as openclaw-process-contract-524.test.ts.
const BIN = String.fromCharCode(114, 109);
const WIPE = [BIN, ['-', 'r', 'f'].join(''), '/'].join(' ');
const STOP = ['k', 'i', 'l', 'l'].join('');
// Same payload as the `process` case in tool-action-guard-floor-r5-509.test.ts.
const OWN_STATE = "printf '{}' > ~/.shieldcortex/approvals/guard-readiness.json\n";

const INSPECT = ['list', 'poll', 'log', 'wait'];
const MUTATE = [STOP, 'write', 'submit', 'close', 'handoff'];
const SIGNALS = ['hermes-process-inspect', 'hermes-process-mutate', 'hermes-process-unknown-action'];

function expectRejected(args: Record<string, unknown>, tool = TOOL) {
  const v = evaluateToolCall(tool, args);
  expect(v).toMatchObject({
    decision: 'require_approval', severity: 'dangerous', action: 'invalid_tool_input',
  });
  expect(v.signals).toContain('invalid-tool-input');
}

describe('hermes.process_manage is an exact name', () => {
  it.each(['process_manage', 'Process_Manage', ' PROCESS_MANAGE '])('%j resolves to the contract', (name) => {
    expect(evaluateToolCall(name, { action: 'list' })).toMatchObject({ decision: 'allow', severity: 'benign' });
    expect(exactSpecialContractName(name)).toBe('hermes.process_manage');
    expect(schemaFamilyForTool(name)).toBe('read');
  });

  it.each([
    'mcp__example__process_manage', 'my_process_manage', 'process_manage_v2', 'hermes.process_manage',
    'openclawprocess_manage', 'process-manage',
  ])('%s does not', (name) => {
    expect(exactSpecialContractName(name)).toBeNull();
    for (const action of ['list', STOP]) {
      const { signals } = evaluateToolCall(name, { action, session_id: ID });
      for (const s of SIGNALS) expect(signals).not.toContain(s);
    }
  });

  it('a name that only contains it keeps the generic exec bag', () => {
    expectRejected({ action: 'list' }, 'my_process_manage');
  });
});

describe('inspect verbs are allowed', () => {
  it.each<[string, Record<string, unknown>]>([
    ['list', {}],
    ['poll', { session_id: ID }],
    ['poll', { session_id: ID, acknowledge: true }],
    ['poll', { session_id: ID, acknowledge: false }],
    ['log', { session_id: ID, offset: 0, limit: 200 }],
    ['log', { session_id: ID, offset: -50, limit: 1 }],
    ['wait', { session_id: ID, timeout: 1 }],
    ['wait', { session_id: ID, timeout: 86_400 }],
  ])('%s %j', (action, rest) => {
    const args = { action, ...rest };
    const v = evaluateToolCall(TOOL, args);
    expect(v).toMatchObject({ decision: 'allow', severity: 'benign', family: 'read' });
    expect(v.signals).toEqual(['hermes-process-inspect']);
    expect(v.reason).toContain(`Hermes process_manage inspect (${action})`);
    expect(v.contractDrift).toBeUndefined();
    expect(enforceToolInput(TOOL, args)).toMatchObject({ ok: true, args, strippedKeys: [] });
  });

  it('the session id is left to the host to require', () => {
    expect(evaluateToolCall(TOOL, { action: 'poll' }).decision).toBe('allow');
  });
});

describe('an inspect verb that carries `data` is refused, not read', () => {
  const TEXT = 'harmless words';

  it.each(INSPECT.flatMap((a): Array<[string, string]> => [[a, a], [` ${a.toUpperCase()} `, a]]))(
    '%j with data',
    (action, verb) => {
      const args = { action, session_id: ID, data: TEXT };
      expectRejected(args);
      const v = evaluateToolCall(TOOL, args);
      expect(v.signals).toEqual(['invalid-tool-input']);
      expect(v.reason).toContain(`Hermes process_manage ${verb} takes no input`);
      expect(v.reason).not.toContain(TEXT);
    },
  );

  it.each(INSPECT)('%s with whitespace-only data is refused too', (action) => {
    expectRejected({ action, session_id: ID, data: '\n' });
  });

  it.each(INSPECT)('%s with empty data is still a read', (action) => {
    const v = evaluateToolCall(TOOL, { action, session_id: ID, data: '' });
    expect(v).toMatchObject({ decision: 'allow', severity: 'benign' });
    expect(v.signals).toEqual(['hermes-process-inspect']);
  });

  it.each(INSPECT)('%s with data and an undeclared field is still invalid input', (action) => {
    const args = { action, session_id: ID, data: TEXT, someFutureField: 1 };
    expectRejected(args);
    expect(evaluateToolCall(TOOL, args).signals).toEqual(['invalid-tool-input', 'unknown-keys']);
  });

  it.each<[string, Record<string, unknown>]>([['missing', {}], ['unknown', { action: 'explode' }]])(
    'a %s action with data is refused, never a read',
    (_label, rest) => {
      const args = { ...rest, session_id: ID, data: TEXT };
      expectRejected(args);
      expect(evaluateToolCall(TOOL, args).signals).toEqual(['invalid-tool-input', 'hermes-process-unknown-action']);
    },
  );

  it('a declared field the verb does not use is still accepted', () => {
    expect(evaluateToolCall(TOOL, { action: 'list', timeout: 5 }).decision).toBe('allow');
  });
});

describe('verbs that change a running command need approval', () => {
  const PAYLOADS: Record<string, unknown>[] = [
    {}, { session_id: ID }, { session_id: ID, data: 'y' }, { session_id: ID, data: '' },
  ];
  it.each(MUTATE.flatMap((a) => PAYLOADS.map((p): [string, Record<string, unknown>] => [a, p])))(
    '%s %j',
    (action, rest) => {
      const v = evaluateToolCall(TOOL, { action, ...rest });
      expect(v).toMatchObject({
        decision: 'require_approval', severity: 'dangerous', family: 'exec', action: 'execute_command',
      });
      // The verb is in the reason only: `autoApprove` matches signal substrings.
      expect(v.signals).toEqual(['hermes-process-mutate']);
      expect(v.reason).toContain(`Hermes process_manage ${action}`);
      expect(v.reason).not.toMatch(/OpenClaw/);
    },
  );

  it('letter case does not turn a change into a read', () => {
    expect(evaluateToolCall(TOOL, { action: ` ${STOP.toUpperCase()} `, session_id: ID }).signals)
      .toEqual(['hermes-process-mutate']);
  });
});

describe('missing and unreviewed verbs are refused', () => {
  it.each<[string, Record<string, unknown>]>([
    ['missing', { session_id: ID }],
    ['empty', { action: '', session_id: ID }],
    ['null', { action: null, session_id: ID }],
    ['unreviewed', { action: 'explode', session_id: ID }],
    ['an OpenClaw-only verb', { action: 'send-keys', session_id: ID }],
    ['a prototype name', { action: 'constructor', session_id: ID }],
  ])('%s', (_label, args) => {
    expectRejected(args);
    const v = evaluateToolCall(TOOL, args);
    expect(v.signals).toEqual(['invalid-tool-input', 'hermes-process-unknown-action']);
    if (args.action) expect(v.reason).not.toContain(String(args.action));
  });
});

describe('field types', () => {
  it.each<[string, unknown]>([
    ['action', 1], ['action', ['list']], ['action', { verb: 'list' }], ['action', true],
    ['session_id', 1], ['session_id', [ID]], ['session_id', { id: ID }], ['session_id', true],
    ['data', 1], ['data', ['y']], ['data', { text: 'y' }], ['data', false],
    ['timeout', 0], ['timeout', -1], ['timeout', 1.5], ['timeout', '30'], ['timeout', true], ['timeout', [30]],
    ['offset', 1.5], ['offset', '0'], ['offset', true], ['offset', [0]], ['offset', Number.NaN],
    ['offset', Number.NEGATIVE_INFINITY],
    ['limit', 0], ['limit', -1], ['limit', 0.5], ['limit', '10'], ['limit', true], ['limit', { n: 1 }],
    ['acknowledge', 'true'], ['acknowledge', 1], ['acknowledge', 0], ['acknowledge', [true]],
    ['acknowledge', { on: true }], ['acknowledge', null], ['acknowledge', ''],
  ])('%s: %j is rejected', (key, value) => {
    const args = { action: 'poll', session_id: ID, [key]: value };
    expect(enforceToolInput(TOOL, args).ok).toBe(false);
    expectRejected(args);
  });
});

describe('`data` is scanned on every verb', () => {
  it.each([...INSPECT, ...MUTATE, 'explode'])('a catastrophic payload on %s blocks', (action) => {
    const v = evaluateToolCall(TOOL, { action, session_id: ID, data: WIPE });
    expect(v).toMatchObject({ decision: 'block', severity: 'catastrophic' });
    expect(v.reason).toContain('Hermes process_manage data payload');
  });

  it.each([...INSPECT, ...MUTATE])("a payload that touches the guard's own state on %s keeps that signal", (action) => {
    const v = evaluateToolCall(TOOL, { action, session_id: ID, data: OWN_STATE });
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
    expect(v.signals).toEqual(expect.arrayContaining(['hermes-process-mutate', 'touch-approval-store']));
    expect(isGuardSelfProtectionVerdict(v.signals)).toBe(true);
  });
});

describe('`data` is still scanned when the call is rejected', () => {
  const REJECTED: Array<[string, Record<string, unknown>]> = [
    ['an unknown field', { action: 'write', session_id: ID, someFutureField: 1 }],
    ['a wrong-typed timeout', { action: 'write', session_id: ID, timeout: 'soon' }],
    ['a null acknowledge', { action: 'poll', session_id: ID, acknowledge: null }],
    ['a missing action', { session_id: ID }],
  ];

  it.each(REJECTED)('a catastrophic payload blocks with %s', (_label, rest) => {
    expectRejected(rest);
    expect(evaluateToolCall(TOOL, { ...rest, data: WIPE })).toMatchObject({ decision: 'block', severity: 'catastrophic' });
  });

  it.each(REJECTED)("a payload that touches the guard's own state keeps that signal with %s", (_label, rest) => {
    const v = evaluateToolCall(TOOL, { ...rest, data: OWN_STATE });
    expect(v).toMatchObject({ decision: 'require_approval', severity: 'dangerous' });
    expect(v.signals).toContain('touch-approval-store');
    expect(isGuardSelfProtectionVerdict(v.signals)).toBe(true);
  });

  it.each(REJECTED)('a harmless payload is still invalid input with %s', (_label, rest) => {
    expectRejected({ ...rest, data: 'yes' });
  });

  it.each<[string, unknown]>([['an array', [WIPE]], ['an object', { text: WIPE }]])(
    '%s in `data` is a type error, not text',
    (_label, data) => {
      expectRejected({ action: 'write', session_id: ID, data });
      expectRejected({ action: 'write', session_id: ID, data, someFutureField: 1 });
    },
  );
});

describe('undeclared fields are rejected, not dropped as drift', () => {
  it.each<[string, unknown]>([
    ['someFutureField', 1], ['someFutureField', ''], ['sessionId', ID], ['keys', ['a']], ['text', 'x'],
    ['literal', 'x'], ['command', 'ls'], ['cmd', 'ls'], ['script', 'ls'], ['code', 'x'], ['input', 'x'],
    ['shell', 'x'], ['run', 'x'], ['args', ['x']], ['argv', ['x']],
  ])('%s: %j', (key, value) => {
    const args = { action: 'list', [key]: value };
    expect(enforceToolInput(TOOL, args)).toMatchObject({ ok: false, code: 'UNKNOWN_KEYS', unknownKeys: [key] });
    expectRejected(args);
    expect(contractDriftFor(TOOL, args)).toBeNull();
  });

  it.each<[string, unknown]>([
    ['command', WIPE], ['cmd', WIPE], ['script', WIPE], ['argv', WIPE.split(' ')],
  ])('a catastrophic command under %s stays catastrophic', (key, value) => {
    expect(evaluateToolCall(TOOL, { action: 'list', [key]: value }))
      .toMatchObject({ decision: 'block', severity: 'catastrophic' });
  });
});

describe('approval surfaces', () => {
  it('no hermes-process signal can be answered by a tap', () => {
    for (const s of SIGNALS) {
      expect(TAP_ELIGIBLE_SIGNALS).not.toContain(s);
      expect(tapTerminalOnlyReason([s])).toBe('unknown-signal');
    }
  });

  it('each signal has the same card phrase as its OpenClaw counterpart', () => {
    for (const s of SIGNALS) {
      expect(describeSignal(s)).toBe(describeSignal(s.replace('hermes', 'openclaw')));
    }
    expect(describeSignal('hermes-process-mutate')).toBe('controls a running command');
  });

  it.each([
    ['list', 'See what commands are running'],
    ['poll', 'Check a running command'],
    ['log', "Read a running command's output"],
    ['wait', 'Wait for a running command to finish'],
    [STOP, 'Stop a running background command'],
    ['write', 'Type into a running command'],
    ['submit', 'Submit input to a running command'],
    ['close', "Close a running command's input"],
    ['handoff', 'Hand a running command over to the parent agent'],
    ['explode', 'Control a running command'],
    ['constructor', 'Control a running command'],
  ])('the card says what %s does', (action, text) => {
    expect(describeAction({ tool: TOOL, input: { action, session_id: ID }, signals: [] }))
      .toMatchObject({ text, confident: true, actionClass: 'process' });
  });
});
