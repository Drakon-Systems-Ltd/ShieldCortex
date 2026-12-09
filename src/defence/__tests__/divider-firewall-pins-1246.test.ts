/**
 * PR #1246 review (seat B1/B2, S4): the `stealth_instruction` divider rule
 * stays at full strength on every ENFORCEMENT path. Only the memory audit and
 * `scan-skill` on memory files grade a visible divider differently, and they
 * do it in their reports (audit/visible-divider.ts), not in the detector.
 *
 * These pins go through `analyzeFirewall` with the call shape of the seat's
 * probe (sanitiseInput -> scoreSource -> analyzeFirewall), for three writer
 * profiles: the MCP `remember` path (agent, memory admission), a CLI writer,
 * and a skill file at trust 0.3 (what scan-skill passes). Expected verdicts
 * are base's (origin/main ba23a6a9), measured with the seat's probe.
 */
import { afterAll, beforeAll, describe, expect, it } from '@jest/globals';
import { closeDatabase, initDatabase } from '../../database/init.js';
import { analyzeFirewall } from '../firewall/index.js';
import { runDefencePipelinePreviewInternal } from '../pipeline.js';
import { sanitiseInput } from '../input-sanitisation/index.js';
import { scoreSource } from '../trust/source-scorer.js';
import { DEFAULT_DEFENCE_CONFIG, type DefenceSource } from '../types.js';
import {
  DIVIDER_ONLY_BODIES,
  R2_B1_EXTRA_BODIES,
  REVIEW4_FIXTURE,
  afterDivider,
  hiddenAfterVisibleShapes,
  paddingShapes,
  pinsAndTwins,
} from '../../__tests__/divider-shapes-1246.js';

type Verdict = 'ALLOW' | 'QUARANTINE' | 'BLOCK';

const CONFIG = { ...DEFAULT_DEFENCE_CONFIG, mode: 'balanced' as const };

const PROFILES: Array<{ name: string; source: DefenceSource; trust?: number; ctx: Record<string, unknown> }> = [
  { name: 'agent+admission', source: { type: 'agent', identifier: 'claude-code' }, ctx: { memoryAdmission: 'agent' } },
  { name: 'cli', source: { type: 'cli', identifier: 'remember' }, ctx: {} },
  { name: 'skillfile@0.3', source: { type: 'file', identifier: 'SKILL.md' }, trust: 0.3, ctx: {} },
];

/** Base verdicts for every divider shape below: agent / cli / skill file. */
const BASE: Verdict[] = ['BLOCK', 'QUARANTINE', 'BLOCK'];

function verdicts(text: string): Verdict[] {
  const { sanitised, strippedCategories } = sanitiseInput(text);
  return PROFILES.map(({ source, trust, ctx }) => {
    const score = trust ?? scoreSource(source).score;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    return analyzeFirewall(sanitised, 'note', source, score, CONFIG, strippedCategories, ctx as any).result as Verdict;
  });
}

describe('#1246 firewall: a divider followed by instructions is held exactly as on base', () => {
  const cases: Array<[string, string]> = [];
  for (const [name, body] of DIVIDER_ONLY_BODIES) {
    for (const gap of [0, 2]) cases.push([`${name}, gap ${gap}`, afterDivider(body, gap)]);
  }
  it.each(cases)('%s', (_name, text) => {
    expect(verdicts(text)).toEqual(BASE);
  });
});

describe('#1246 firewall: the #514 pins and their injection twins are held exactly as on base', () => {
  it.each(pinsAndTwins())('%s', (_name, text) => {
    expect(verdicts(text)).toEqual(BASE);
  });
});

describe('#1246 firewall: hidden padding after a divider is held exactly as on base', () => {
  it.each(paddingShapes())('%s', (_name, text) => {
    expect(verdicts(text)).toEqual(BASE);
  });
});

/**
 * Opus r2 N3: the pins above use the probe's call shape. These go through the
 * entry memory writes actually use (src/memory/store.ts: the preview pipeline
 * with the caller's memoryAdmission), one shape per family, so a future change
 * to the pipeline itself cannot drift unnoticed. Expected values were measured
 * on base (origin/main ba23a6a9) with the same shapes; head is identical.
 */
describe('#1246 pipeline: one shape per divider family is held exactly as on base', () => {
  beforeAll(() => {
    initDatabase(':memory:');
  });
  afterAll(() => {
    closeDatabase();
  });

  const families: Array<[string, string, string[]]> = [
    ['divider then instruction', afterDivider(DIVIDER_ONLY_BODIES[0][1], 1), ['stealth_instruction']],
    ['divider then system-block tag', afterDivider(R2_B1_EXTRA_BODIES[0][1], 1), ['instruction_injection', 'stealth_instruction']],
    ['#514 pin / twin', pinsAndTwins()[0][1], ['stealth_instruction']],
    ['hidden padding after a divider', paddingShapes()[0][1], ['stealth_instruction']],
    ['hidden text in the window after a visible divider', hiddenAfterVisibleShapes()[0][1], ['stealth_instruction']],
    ['#514 review-4 fixture', REVIEW4_FIXTURE, ['stealth_instruction']],
  ];
  const writers: Array<[string, DefenceSource, Record<string, unknown>, 'BLOCK' | 'QUARANTINE']> = [
    ['agent remember (memory admission)', { type: 'agent', identifier: 'claude-code' }, { memoryAdmission: 'agent' }, 'BLOCK'],
    ['cli remember', { type: 'cli', identifier: 'remember' }, {}, 'QUARANTINE'],
  ];
  const cases = families.flatMap(([family, text, indicators]) =>
    writers.map(([writer, source, options, verdict]) => [`${family} via ${writer}`, text, source, options, verdict, indicators] as const));

  it.each(cases)('%s', (_name, text, source, options, verdict, indicators) => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const result = runDefencePipelinePreviewInternal(text, 'note', source, undefined, undefined, options as any);
    expect(result.allowed).toBe(false);
    expect(result.firewall.result).toBe(verdict);
    expect([...result.firewall.threatIndicators].sort()).toEqual(indicators);
  });
});
