/**
 * Saves from OpenClaw that the server holds for review, and saves while memory
 * creation is paused or the emergency stop is active. Real hook, real plugin,
 * real server, real database.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import {
  CALLERS, HELD_ANSWER, HOLD_PATTERN_NAME, HOLD_WORD, holdPattern, homes, type Caller, type SaveHome,
} from './support/openclaw-save-harness.js';

const PLAIN = 'We decided to store the garden lamps in the dry cellar because the old shed roof leaks in winter.';
const HELD = `We decided to hang the ${HOLD_WORD} beside the garden door because visitors cannot see the step.`;

const { make, removeAll } = homes();
afterEach(removeAll);

/** Ask the server directly, through the same stand-in for npx. */
async function answerOf(home: SaveHome, args: Record<string, unknown>): Promise<string> {
  const { ROOT } = await import('./support/openclaw-save-harness.js');
  const out = await home.node([
    `${ROOT}src/__tests__/support/openclaw-save-npx.mjs`, 'mcporter', 'call', '--stdio', `${ROOT}dist/index.js`,
    'remember', '--args', JSON.stringify({ project: 'openclaw', ...args }),
  ]);
  return out.replace(/\n$/, '');
}

function expectResult(
  home: SaveHome, caller: Caller, messages: string[][],
  expected: { keyword: string; session: string; audit: Record<string, unknown> },
): void {
  if (caller === 'plugin') expect(home.auditRows()).toEqual([expect.objectContaining({ count: 0, ...expected.audit })]);
  else expect(messages).toEqual([[caller === 'keyword' ? expected.keyword : expected.session]]);
}

(process.platform === 'win32' ? describe.skip : describe)('a save that is held for review', () => {
  it.each(CALLERS)('%s: says so, and does not count it as saved', async (caller) => {
    const home = make();
    const { messages, output } = await home.run([{ init: true }, holdPattern, home.step(caller, HELD)]);
    expect(home.rows('quarantine')).toHaveLength(1);
    expect(home.rows('memories')).toEqual([]);
    expect(home.list()).toEqual([]);
    expectResult(home, caller, messages, {
      keyword: '⏸️ Held for review, not saved. You can review it in the ShieldCortex quarantine list.',
      session: '🧠 ShieldCortex: 1 held for review.',
      audit: { held: 1, notSaved: 0 },
    });
    expect(output).not.toContain(HOLD_WORD);
  }, 240_000);

  it('the answer of the server is the fixed sentence and nothing else', async () => {
    const home = make();
    await home.run([{ init: true }, holdPattern]);
    const answer = await answerOf(home, { title: 'Garden door', content: HELD });
    expect(answer).toBe(HELD_ANSWER);

    const [row] = home.rows('quarantine');
    expect(String(row.reason).length).toBeGreaterThan(0);
    for (const word of [String(row.reason), HOLD_PATTERN_NAME, HOLD_WORD, 'Garden door', String(row.anomaly_score)]) {
      expect(answer).not.toContain(word);
    }
  }, 240_000);

  it('is not claimed when the quarantine row could not be written', async () => {
    const home = make();
    await home.run([
      { init: true }, holdPattern,
      { sql: "CREATE TRIGGER no_quarantine BEFORE INSERT ON quarantine BEGIN SELECT RAISE(ABORT, 'disk'); END" },
    ]);
    const answer = await answerOf(home, { title: 'Garden door', content: HELD });
    expect(answer).toMatch(/^Failed to remember: Error: Memory blocked by defence firewall: /);
    const { messages } = await home.run([home.step('keyword', HELD)]);
    expect(messages).toEqual([['❌ Not saved to Cortex memory: the security scan did not allow it.']]);
    expect(home.rows('quarantine')).toEqual([]);
    expect(home.rows('memories')).toEqual([]);
    expect(home.list()).toEqual([]);
  }, 240_000);

  it('mixed results of one session are counted apart', async () => {
    const home = make();
    const { messages } = await home.run([{ init: true }, holdPattern, home.session('session end', [PLAIN, HELD])]);
    expect(messages).toEqual([['🧠 ShieldCortex: Saved 1 memory from this session. 1 held for review.']]);
  }, 240_000);
});

(process.platform === 'win32' ? describe.skip : describe)('saving while it is switched off', () => {
  it.each(CALLERS)('%s: paused', async (caller) => {
    const home = make();
    const { messages } = await home.run([{ init: true }, { mode: 'paused' }, home.step(caller, PLAIN)]);
    expect(home.calls()).toHaveLength(1);
    expect(home.rows('memories')).toEqual([]);
    expect(home.list()).toEqual([]);
    expectResult(home, caller, messages, {
      keyword: '❌ Not saved to Cortex memory: saving memories is paused.',
      session: '🧠 ShieldCortex: 1 not saved. Saving memories is paused.',
      audit: { held: 0, notSaved: 1, codes: ['paused'] },
    });
  }, 240_000);

  it('remember changes no stored memory while saving is paused', async () => {
    const PAUSED = 'Failed to remember: Error: Memory creation is currently paused. Use the dashboard to resume.';
    const title = 'Kettle schema model with purple marbles near green window';
    const home = make();
    await home.run([{ init: true }]);
    expect(await answerOf(home, { title, content: 'Kettle schema model with purple marbles' })).toContain('✓ Remembered: "');
    await home.run([{ mode: 'paused' }]);
    const before = home.rows('memories');
    expect(before).toHaveLength(1);

    const update = { title, content: 'The kettle schema model has three tables now.' };
    expect(await answerOf(home, update)).toBe(PAUSED);
    expect(home.rows('memories')).toEqual(before);
    // The same text again, and a text the save filter does not keep.
    expect(await answerOf(home, { title, content: 'Kettle schema model with purple marbles' })).toBe(PAUSED);
    expect(await answerOf(home, { title: 'Path', content: 'the file is at /srv/app/demo.txt' })).toBe(PAUSED);
    expect(home.rows('memories')).toEqual(before);
    // The title and content checks come first.
    expect(await answerOf(home, { title: ' ', content: 'x' })).toContain('Failed to remember: Title cannot be empty.');

    await home.run([{ mode: 'active' }]);
    expect(await answerOf(home, update)).toContain('✓ Remembered: "');
    expect(home.rows('memories')).not.toEqual(before);
  }, 240_000);

  describe.each([0, 1] as const)('emergency stop, with exit code %i', (exit) => {
    it.each(CALLERS)('%s', async (caller) => {
      const home = make();
      const { messages } = await home.run([{ init: true }, { mode: 'kill_switch' }, { stub: { exit } }, home.step(caller, PLAIN)]);
      expect(home.calls()).toHaveLength(1);
      expect(home.rows('memories')).toEqual([]);
      expect(home.list()).toEqual([]);
      expectResult(home, caller, messages, {
        keyword: '❌ Not saved to Cortex memory: the ShieldCortex emergency stop is active.',
        session: '🧠 ShieldCortex: 1 not saved. The ShieldCortex emergency stop is active.',
        audit: { held: 0, notSaved: 1, codes: ['emergency-stop'] },
      });
    }, 240_000);
  });
});
