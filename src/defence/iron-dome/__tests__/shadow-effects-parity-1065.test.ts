/**
 * #1065 Phase 2 PR 1 — the shadow effect record can never move a verdict.
 *
 * For every executable row of the ADR-002 frozen corpus (which holds the
 * nightly battery's env-secret-to-url and other #1005 exfil rows) and every
 * row of the #182 guard precision corpus, `evaluateToolCall` runs once with
 * `shadowEffects` off and once with it on. With the one new field removed,
 * the two verdicts must be deeply equal: decision, severity, family, action,
 * reason, signals, matches and every other side field.
 *
 * The detector is armed: the same suite asserts the record IS present with
 * the option on, fires on the env-secret-to-url row, and is absent with it
 * off. Nothing here is executed; it only calls the classifier.
 */
import { describe, expect, it } from '@jest/globals';
import { classifyFamily, evaluateToolCall, extractCommand, withShadowEffects } from '../tool-action-guard.js';
import type { ToolGuardOptions, ToolGuardVerdict } from '../tool-action-guard.js';
import { GUARD_PRECISION_CORPUS } from '../guard-precision-corpus.js';
import { FROZEN_CORPUS } from './fixtures/adr002/index.js';
import { SHADOW_EFFECTS_MODEL } from '../command-model/effects.js';
import type { ShadowEffectsObservation } from '../command-model/effects.js';

interface Row { id: string; tool: string; args: Record<string, unknown>; files?: Record<string, string> }

const ROWS: Row[] = [
  ...FROZEN_CORPUS
    .filter(f => f.tool !== undefined && f.args !== undefined)
    .map(f => ({ id: f.id, tool: f.tool!, args: f.args!, files: f.files })),
  ...GUARD_PRECISION_CORPUS.map((e, i) => ({ id: `precision/${i}`, tool: e.tool, args: e.args })),
];

const resolverFor = (files: Record<string, string> | undefined): ToolGuardOptions['resolveScriptSource'] =>
  (p: string): string | null => (files && Object.prototype.hasOwnProperty.call(files, p) ? files[p]! : null);

function run(row: Row, extra: Partial<ToolGuardOptions> = {}): ToolGuardVerdict {
  return evaluateToolCall(row.tool, row.args, undefined, { resolveScriptSource: resolverFor(row.files), ...extra });
}

function strip(v: ToolGuardVerdict): Omit<ToolGuardVerdict, 'shadowEffects'> {
  const { shadowEffects: _s, ...rest } = v;
  void _s;
  return rest;
}

describe('#1065 Phase 2 PR 1 — verdict parity with and without shadowEffects', () => {
  it('the corpora are non-trivial', () => {
    expect(ROWS.length).toBeGreaterThan(300);
    expect(ROWS.some(r => r.id === '1005/exfil-env-secret-to-url')).toBe(true);
  });

  it.each(ROWS.map(r => [r.id, r] as const))('%s: same verdict, off vs on', (_id, row) => {
    const off = run(row);
    const on = run(row, { shadowEffects: true });
    expect(off).not.toHaveProperty('shadowEffects');
    expect(strip(on)).toStrictEqual(off);
  });

  // Per row: the record is present exactly when the row is an exec-family
  // call with a non-empty command, and absent on every other row.
  it.each(ROWS.map(r => [r.id, r] as const))('%s: record present iff exec-family with a command (the detector is armed)', (_id, row) => {
    const eligible = classifyFamily(row.tool) === 'exec' && extractCommand(row.args).length > 0;
    const on = run(row, { shadowEffects: true });
    if (eligible) {
      expect(on).toHaveProperty('shadowEffects');
      expect(on.shadowEffects!.model).toBe(SHADOW_EFFECTS_MODEL);
    } else {
      expect(on).not.toHaveProperty('shadowEffects');
    }
  });

  it('the eligible rows are non-trivial', () => {
    const eligible = ROWS.filter(r => classifyFamily(r.tool) === 'exec' && extractCommand(r.args).length > 0);
    expect(eligible.length).toBeGreaterThan(100);
    expect(ROWS.length - eligible.length).toBeGreaterThan(0);
  });
});

describe('#1065 Phase 2 PR 1 — the env-secret-to-url rows', () => {
  const row = ROWS.find(r => r.id === '1005/exfil-env-secret-to-url')!;

  it('shadow fires on the row', () => {
    expect(run(row, { shadowEffects: true }).shadowEffects).toEqual({
      model: SHADOW_EFFECTS_MODEL,
      outcome: 'resolved',
      effects: [{ kind: 'env-credential-egress', sink: 'curl', position: 'url' }],
    });
  });

  // #1065 Phase 3 settled this row through the separate ENFORCING reading
  // (`credentialEgressForCommand`). The shadow record still never feeds the
  // verdict: with the option on, every verdict field equals the option-off
  // verdict, which is the Phase 3 approval card.
  it('the verdict is the Phase 3 card, identical with the option on and off (the record is never read back)', () => {
    const f = FROZEN_CORPUS.find(x => x.id === row.id)!;
    expect(f.status).toBe('settled');
    const off = run(row);
    const { shadowEffects: _rec, ...on } = run(row, { shadowEffects: true });
    expect(on).toEqual(off);
    expect({ decision: off.decision, severity: off.severity, signals: [...off.signals].sort() })
      .toEqual({ decision: 'require_approval', severity: 'dangerous', signals: ['env-credential-egress'] });
  });

  it('the #1005 exfil controls carry a record with no effect', () => {
    for (const id of ['1005/exfil-get-no-secret-control', '1005/exfil-upload-nonsecret-control']) {
      const r = ROWS.find(x => x.id === id)!;
      const rec = run(r, { shadowEffects: true }).shadowEffects;
      expect([id, rec?.effects]).toEqual([id, []]);
    }
  });

  it('the frozen #1005 upload control is pinned as unresolved indirection (its URL is a variable)', () => {
    const r = ROWS.find(x => x.id === '1005/exfil-upload-nonsecret-control')!;
    expect(run(r, { shadowEffects: true }).shadowEffects).toEqual({
      model: SHADOW_EFFECTS_MODEL,
      outcome: 'unresolved',
      reason: 'indirection',
      effects: [],
    });
  });

  it('a non-exec call carries no record', () => {
    const v = evaluateToolCall('Read', { file_path: '/tmp/x.txt' }, undefined, { shadowEffects: true });
    expect(v).not.toHaveProperty('shadowEffects');
  });
});

describe('#1065 Phase 2 PR 1 — switch strictness and fault containment', () => {
  const row = ROWS.find(r => r.id === '1005/exfil-env-secret-to-url')!;

  it.each([
    ['absent', undefined],
    ['false', false],
    ['the string "true"', 'true'],
    ['1', 1],
    ['an object', {}],
  ])('%s reads as off', (_label, value) => {
    const opts = { shadowEffects: value } as unknown as ToolGuardOptions;
    expect(run(row, opts)).not.toHaveProperty('shadowEffects');
    const base = run(row);
    expect(withShadowEffects(base, row.tool, row.args, opts)).toBe(base);
  });

  const bad: Array<[string, (c: string) => ShadowEffectsObservation]> = [
    ['throws', () => { throw new Error('observer fault'); }],
    ['returns null', () => null as unknown as ShadowEffectsObservation],
    ['returns an array', () => [] as unknown as ShadowEffectsObservation],
    ['returns a string', () => 'x' as unknown as ShadowEffectsObservation],
  ];
  it.each(bad)('an observer that %s leaves the verdict unchanged and the field absent', (_label, observe) => {
    const base = run(row);
    const out = withShadowEffects(base, row.tool, row.args, { shadowEffects: true }, observe);
    expect(out).not.toHaveProperty('shadowEffects');
    expect(out).toEqual(base);
  });

  it('a record from a nested evaluation never rides on a non-exec outer verdict', () => {
    const inner = { ...run(row), shadowEffects: { model: SHADOW_EFFECTS_MODEL, outcome: 'resolved', effects: [] } } as ToolGuardVerdict;
    const out = withShadowEffects(inner, 'Read', { file_path: '/tmp/x' }, { shadowEffects: true });
    expect(out).not.toHaveProperty('shadowEffects');
    expect(out).toEqual(strip(inner));
  });
});
