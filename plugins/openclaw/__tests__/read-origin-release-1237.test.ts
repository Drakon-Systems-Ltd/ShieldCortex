import { describe, it, expect } from '@jest/globals';
import { createInterceptor, DEFAULT_CONFIG, isReadOriginVerdict, type BrokerRuntime } from '../interceptor.js';
import { evaluateToolCall, isReadOriginCredentialVerdict } from '../../../src/defence/iron-dome/tool-action-guard.js';
import { brokerDecision, timeoutOutcome } from '../../../src/defence/iron-dome/approval-broker.js';
import { runJudge } from '../../../src/defence/iron-dome/approval-judge.js';
import { normaliseBrokerConfig } from '../../../src/defence/iron-dome/broker-config.js';

/**
 * read-secret-file, Option B (PR #1237 r2, P1-f) in the OpenClaw interceptor.
 * A verdict the core marks `readOrigin` (a file-content read of a recognised
 * credential store) is released only by a human answer: no `autoApprove`
 * entry, no broker pre-clear and no broker approve-on-silence. Controls: the
 * same entries release a shell `cat` of the same store and a Write/Edit
 * `touch-sensitive-path` card exactly as on main, and a verdict without the
 * field (an older dist) behaves as main. Every path is fabricated.
 */

const okPipeline = () => ({
  allowed: true,
  firewall: { result: 'ALLOW' as const, reason: '', threatIndicators: [] as string[], anomalyScore: 0, blockedPatterns: [] as string[] },
  trust: { score: 0.5 },
  sensitivity: { level: 'INTERNAL' },
  fragmentation: null,
  auditId: 1,
});

type Call = { tool: string; args: Record<string, unknown> };
const READ_CARD: Call = { tool: 'Read', args: { file_path: '/home/u/.ssh/id_ed25519' } };
const MCP_READ_CARD: Call = { tool: 'mcp__fixturefs__read_text_file', args: { path: '/fixture/vault/demo.kdbx' } };
const SHELL_CAT: Call = { tool: 'Bash', args: { command: 'cat /home/u/.ssh/id_ed25519' } };
const WRITE_CARD: Call = { tool: 'Write', args: { file_path: '/fixture/app/.env', content: 'A=1' } };
const EDIT_CARD: Call = { tool: 'Edit', args: { file_path: '/home/u/.ssh/known_hosts', old_string: 'a', new_string: 'b' } };
// Older-dist compatibility calls: inert paths only.
const INERT_READ: Call = { tool: 'Read', args: { file_path: '/fixture/app/docs/notes.md' } };
const INERT_MCP_READ: Call = { tool: 'mcp__fixturefs__read_text_file', args: { path: '/fixture/app/docs/notes.md' } };
const ENTRIES: string[] = ['', 'read', 'READ', 'unknown', 'access', 'secret', 'path', 'sensitive', 'touch',
  'Touch-Sensitive-Path', 'access_secret_path'];

function mainMatches(entry: string, v: { family: string; action: string; signals: string[] }): boolean {
  const hay = [v.family, v.action, ...v.signals].map(s => String(s).toLowerCase());
  const n = entry.toLowerCase();
  return hay.some(h => h === n || h.includes(n));
}

function preClearingBroker(approvalMs = 0): BrokerRuntime {
  return {
    config: normaliseBrokerConfig({ enabled: true }),
    runJudge: runJudge as BrokerRuntime['runJudge'],
    brokerDecision: ((input: Parameters<typeof brokerDecision>[0]) => {
      const d = brokerDecision(input);
      return { ...d, outcome: 'pre_clear', reason: 'test shim: pre-clears everything', canAutoApproveOnTimeout: true, audit: { ...d.audit, outcome: 'pre_clear' } };
    }) as unknown as BrokerRuntime['brokerDecision'],
    timeoutOutcome: timeoutOutcome as unknown as BrokerRuntime['timeoutOutcome'],
    ...(approvalMs > 0 ? { approvalTimeoutMs: (() => approvalMs) as unknown as BrokerRuntime['approvalTimeoutMs'] } : {}),
  };
}

/** A broker that holds every brokerable call for the operator (`brokered` is
 *  set, nothing is pre-cleared), so a non-human-only card still reaches the
 *  approver. */
function holdingBroker(): BrokerRuntime {
  return {
    config: normaliseBrokerConfig({ enabled: true }),
    runJudge: runJudge as BrokerRuntime['runJudge'],
    brokerDecision: ((input: Parameters<typeof brokerDecision>[0]) => {
      const d = brokerDecision(input);
      return { ...d, outcome: 'hold', reason: 'test shim: holds everything', canAutoApproveOnTimeout: false, audit: { ...d.audit, outcome: 'hold' } };
    }) as unknown as BrokerRuntime['brokerDecision'],
    timeoutOutcome: timeoutOutcome as unknown as BrokerRuntime['timeoutOutcome'],
  };
}

type Evaluator = (t: string, a: Record<string, unknown>) => ReturnType<typeof evaluateToolCall>;
/**
 * A dist that predates the marker: a synthetic card of the read card's shape
 * (decision, severity, family, action and signal as the real read card carries
 * them) with NO `readOrigin` field. Built from the inert call's own verdict;
 * no store path is evaluated.
 */
const olderDist: Evaluator = (t, a) => ({
  ...evaluateToolCall(t, a),
  decision: 'require_approval', severity: 'dangerous', family: t === 'Read' ? 'read' : 'unknown',
  action: 'access_secret_path', signals: ['touch-sensitive-path'], reason: 'test shim: an unmarked read card from an older dist',
});

function interceptor(guard: Record<string, unknown>, opts: { extra?: Record<string, unknown>; broker?: BrokerRuntime; warnings?: string[]; evaluate?: Evaluator; bindAudit?: (entry: unknown, args?: Record<string, unknown>) => unknown; warnImpl?: (message: string) => void } = {}) {
  const config = {
    ...DEFAULT_CONFIG,
    ...(opts.extra ?? {}),
    logger: { info: () => {}, warn: (m: string) => { opts.warnImpl?.(m); opts.warnings?.push(m); } },
    actionGuard: { ...DEFAULT_CONFIG.actionGuard, enabled: true, enforce: true, ...guard },
  } as any;
  return createInterceptor(config, okPipeline as any, {
    evaluateToolCall: (opts.evaluate ?? evaluateToolCall) as any,
    ...(opts.broker ? { broker: opts.broker } : {}),
    ...(opts.bindAudit ? { bindAudit: opts.bindAudit } : {}),
    maxPromptsPerMinute: 10_000,
  } as any);
}

/** 'released' (no prompt, no throw) or 'asked' (the approver was called once and its "no" denied). */
async function outcome(i: ReturnType<typeof interceptor>, c: Call): Promise<'released' | 'asked'> {
  let asked = 0;
  try {
    await i.handleToolCall({ toolName: c.tool, arguments: c.args, requireApproval: async () => { asked += 1; return false; } });
  } catch (e) {
    if (!/denied by user/.test(String((e as Error).message)) || asked !== 1) throw e;
    return 'asked';
  }
  if (asked !== 0) throw new Error(`released after ${asked} prompt(s)`);
  return 'released';
}

describe('PR #1237 P1-f — the OpenClaw interceptor releases a read-origin card only on a human answer', () => {
  it('premise: the read cards carry the marker, the shell/Write/Edit cards do not, and the predicates agree', () => {
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      const v = evaluateToolCall(c.tool, c.args);
      expect({ c, d: v.decision, s: v.signals, core: isReadOriginCredentialVerdict(v), plugin: isReadOriginVerdict(v) })
        .toEqual({ c, d: 'require_approval', s: ['touch-sensitive-path'], core: true, plugin: true });
    }
    for (const c of [SHELL_CAT, WRITE_CARD, EDIT_CARD]) {
      const v = evaluateToolCall(c.tool, c.args);
      expect({ c, d: v.decision, s: v.signals, core: isReadOriginCredentialVerdict(v), plugin: isReadOriginVerdict(v) })
        .toEqual({ c, d: 'require_approval', s: ['touch-sensitive-path'], core: false, plugin: false });
    }
    for (const x of [undefined, null, {}, { readOrigin: 'true' }, { readOrigin: 1 }]) {
      expect({ x, core: isReadOriginCredentialVerdict(x), plugin: isReadOriginVerdict(x) }).toEqual({ x, core: false, plugin: false });
    }
  });

  it('no autoApprove entry releases a built-in Read or an MCP read store card', async () => {
    for (const entry of ENTRIES) {
      for (const c of [READ_CARD, MCP_READ_CARD]) {
        expect({ entry, tool: c.tool, o: await outcome(interceptor({ autoApprove: [entry] }), c) }).toEqual({ entry, tool: c.tool, o: 'asked' });
      }
    }
  });

  it('control: the same entries release the shell cat and the Write/Edit cards exactly as on main', async () => {
    for (const entry of ENTRIES) {
      for (const c of [SHELL_CAT, WRITE_CARD, EDIT_CARD]) {
        const want = mainMatches(entry, evaluateToolCall(c.tool, c.args)) ? 'released' : 'asked';
        expect({ entry, tool: c.tool, o: await outcome(interceptor({ autoApprove: [entry] }), c) }).toEqual({ entry, tool: c.tool, o: want });
      }
    }
  });

  it('a broker that pre-clears: both read cards are asked; the shell cat is still pre-cleared', async () => {
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      const warnings: string[] = [];
      expect({ tool: c.tool, o: await outcome(interceptor({}, { broker: preClearingBroker(), warnings }), c) }).toEqual({ tool: c.tool, o: 'asked' });
      expect(warnings.some(w => /PRE-CLEARED/.test(w))).toBe(false);
    }
    const warnings: string[] = [];
    expect(await outcome(interceptor({}, { broker: preClearingBroker(), warnings }), SHELL_CAT)).toBe('released');
    expect(warnings.some(w => /PRE-CLEARED/.test(w))).toBe(true);
  });

  it('a broker that pre-cleared: silence before the deadline DENIES a read card', async () => {
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      let asked = 0;
      await expect(interceptor({}, { broker: preClearingBroker(20) }).handleToolCall({
        toolName: c.tool, arguments: c.args, requireApproval: () => { asked += 1; return new Promise<boolean>(() => {}); },
      })).rejects.toThrow(/no answer from the operator/);
      expect(asked).toBe(1);
    }
  });

  it('a broker, unattended: a read card is DENIED even where failurePolicy.high is "allow"', async () => {
    const extra = { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } };
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      await expect(interceptor({}, { broker: preClearingBroker(), extra }).handleToolCall({ toolName: c.tool, arguments: c.args })).rejects.toThrow(/no approver/);
    }
  });

  it('#1271 a broker, approver ERROR: a read card is DENIED even where failurePolicy.high is "allow"', async () => {
    const extra = { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } };
    for (const broker of [preClearingBroker, holdingBroker]) {
      for (const c of [READ_CARD, MCP_READ_CARD]) {
        let asked = 0;
        const warnings: string[] = [];
        await expect(interceptor({}, { broker: broker(), extra, warnings }).handleToolCall({
          toolName: c.tool, arguments: c.args, requireApproval: async () => { asked += 1; throw new Error('approver transport failed'); },
        })).rejects.toThrow(/approval error/);
        expect({ broker: broker.name, tool: c.tool, asked }).toEqual({ broker: broker.name, tool: c.tool, asked: 1 });
        expect(warnings.some(w => /requireApproval error: approver transport failed — failure policy: deny \(human-only floor/.test(w))).toBe(true);
      }
    }
    // Control: the same approver error on a card that is not human-only, with
    // the broker on and holding, still follows failurePolicy.high = allow.
    let asked = 0;
    const warnings: string[] = [];
    await expect(interceptor({}, { broker: holdingBroker(), extra, warnings }).handleToolCall({
      toolName: SHELL_CAT.tool, arguments: SHELL_CAT.args, requireApproval: async () => { asked += 1; throw new Error('approver transport failed'); },
    })).resolves.toBeUndefined();
    expect(asked).toBe(1);
    expect(warnings.some(w => /requireApproval error: approver transport failed — failure policy: allow$/.test(w))).toBe(true);
  });

  it('#1271 control: NO broker, approver ERROR: a read card follows failurePolicy.high = "allow"', async () => {
    // Without a broker decision the failure policy keeps its documented
    // meaning, for a human-only card too (#1272 review, finding 1).
    const extra = { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } };
    for (const c of [READ_CARD, MCP_READ_CARD]) {
      let asked = 0;
      const warnings: string[] = [];
      await expect(interceptor({}, { extra, warnings }).handleToolCall({
        toolName: c.tool, arguments: c.args, requireApproval: async () => { asked += 1; throw new Error('approver transport failed'); },
      })).resolves.toBeUndefined();
      expect({ tool: c.tool, asked }).toEqual({ tool: c.tool, asked: 1 });
      expect({ tool: c.tool, allowed: warnings.some(w => /requireApproval error: approver transport failed — failure policy: allow$/.test(w)) })
        .toEqual({ tool: c.tool, allowed: true });
    }
  });

  it('#1271 a throwing audit binding does not replace the human-only denial', async () => {
    const extra = { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } };
    const warnings: string[] = [];
    await expect(interceptor({}, {
      broker: holdingBroker(),
      extra,
      warnings,
      bindAudit: () => { throw new Error('audit dir unavailable'); },
    }).handleToolCall({
      toolName: READ_CARD.tool,
      arguments: READ_CARD.args,
      requireApproval: async () => { throw new Error('approver transport failed'); },
    })).rejects.toThrow(/ShieldCortex: tool call blocked — approval error/);
    expect(warnings.some(w => /audit failed \(deny\): audit dir unavailable/.test(w))).toBe(true);
  });

  it('#1271 a Symbol from the audit binding, or a throwing warning, still denies', async () => {
    const extra = { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } };
    const call = {
      toolName: READ_CARD.tool,
      arguments: READ_CARD.args,
      requireApproval: async () => { throw new Error('approver transport failed'); },
    };
    await expect(interceptor({}, {
      broker: holdingBroker(),
      extra,
      bindAudit: () => { throw Symbol('audit'); },
    }).handleToolCall(call)).rejects.toThrow(/ShieldCortex: tool call blocked — approval error/);
    await expect(interceptor({}, {
      broker: holdingBroker(),
      extra,
      bindAudit: () => { throw new Error('audit dir unavailable'); },
      warnImpl: () => { throw new Error('logger down'); },
    }).handleToolCall(call)).rejects.toThrow(/ShieldCortex: tool call blocked — approval error/);
  });

  it('an older dist (field absent) behaves as main: the allowlist releases its unmarked read card', async () => {
    for (const c of [INERT_READ, INERT_MCP_READ]) {
      expect({ tool: c.tool, o: await outcome(interceptor({ autoApprove: ['touch'] }, { evaluate: olderDist }), c) }).toEqual({ tool: c.tool, o: 'released' });
    }
  });

  it('operator postures are unchanged: advisory lets it run; unattended without a broker follows the failure policy', async () => {
    await expect(interceptor({ enforce: false }).handleToolCall({ toolName: READ_CARD.tool, arguments: READ_CARD.args })).resolves.toBeUndefined();
    await expect(interceptor({}).handleToolCall({ toolName: READ_CARD.tool, arguments: READ_CARD.args })).rejects.toThrow(/no approver/);
    const allow = interceptor({}, { extra: { failurePolicy: { ...DEFAULT_CONFIG.failurePolicy, high: 'allow' } } });
    await expect(allow.handleToolCall({ toolName: READ_CARD.tool, arguments: READ_CARD.args })).resolves.toBeUndefined();
  });
});
