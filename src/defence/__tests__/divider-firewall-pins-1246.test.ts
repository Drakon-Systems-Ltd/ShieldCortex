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
import { describe, expect, it } from '@jest/globals';
import { analyzeFirewall } from '../firewall/index.js';
import { sanitiseInput } from '../input-sanitisation/index.js';
import { scoreSource } from '../trust/source-scorer.js';
import { DEFAULT_DEFENCE_CONFIG, type DefenceSource } from '../types.js';
import {
  DIVIDER_ONLY_BODIES,
  afterDivider,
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
