/**
 * The four places in the OpenClaw hook and plugin that save a memory. Each one
 * is driven end to end against the real server: what is stored, what the user
 * reads, and what goes on the list of saved texts.
 */
import { afterEach, describe, expect, it } from '@jest/globals';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { frameRecallBlock } from '../../scripts/lib/recall-frame.mjs';
import {
  CALLERS, CALLER_TAGS, LIST_FILE, OLD_LIST_FILE, homes, startReceiver, storedText, type Caller, type SaveHome, type Step,
} from './support/openclaw-save-harness.js';

const TEXT = 'We decided to descale the blue kettle in the test kitchen every second Monday morning '
  + 'because the water in this building leaves a thick white layer behind.';
/** The same text with another last word. */
const NEAR_TEXT = TEXT.replace('behind.', 'inside.');

const { make, removeAll } = homes();
afterEach(removeAll);

const SAVED_LINE: Record<Exclude<Caller, 'plugin'>, RegExp> = {
  'session end': /^🧠 ShieldCortex: Saved 1 memory from this session\.$/,
  'session stop': /^🧠 ShieldCortex: Saved 1 memory before session end\.$/,
  keyword: /^✅ Saved to Cortex memory \([a-z]+\)\.$/,
};

function expectNothingSaved(
  home: SaveHome, caller: Caller, messages: string[][], tries: number,
  code = 'input-refused', reason = 'ShieldCortex did not accept the request',
): void {
  if (caller === 'plugin') {
    expect(home.auditRows()).toEqual(Array.from({ length: tries }, () => (
      expect.objectContaining({ hook: 'llm_output', count: 0, held: 0, notSaved: 1, codes: [code] })
    )));
    return;
  }
  expect(messages).toHaveLength(tries);
  for (const lines of messages) {
    expect(lines).toEqual([caller === 'keyword'
      ? `❌ Not saved to Cortex memory: ${reason}.`
      : '🧠 ShieldCortex: 1 not saved.']);
  }
}

// The stand-in for npx is a script with a #! line, which Windows cannot start.
(process.platform === 'win32' ? describe.skip : describe)('saving from OpenClaw', () => {
  it.each(CALLERS)('%s: the memory is stored, with its tags as a list', async (caller) => {
    const home = make();
    const { messages } = await home.run([{ init: true }, home.step(caller, TEXT)]);

    const rows = home.rows('memories');
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ project: 'openclaw', scope: 'global' });
    expect(String(rows[0].content)).toContain('descale the blue kettle');
    expect(JSON.parse(String(rows[0].tags))).toEqual(expect.arrayContaining(CALLER_TAGS[caller]));
    expect(home.calls()[0].args.tags).toEqual(CALLER_TAGS[caller]);
    expect(home.list()).toHaveLength(1);
    if (caller === 'plugin') {
      expect(home.auditRows()).toEqual([expect.objectContaining({ count: 1, held: 0, notSaved: 0, skipped: 0, refused: 0 })]);
      expect(home.auditRows()[0]).not.toHaveProperty('codes');
    } else {
      expect(messages).toEqual([[expect.stringMatching(SAVED_LINE[caller])]]);
    }
  }, 240_000);

  it('a memory from the distill step also has the distill tag', async () => {
    const model = await startReceiver(JSON.stringify({
      choices: [{ message: { content: JSON.stringify({ memories: [{ title: 'Kettle care', content: TEXT, category: 'note', salience: 0.6 }] }) } }],
    }));
    try {
      const home = make();
      await home.run([{ init: true }, home.step('session end', TEXT), home.step('session stop', NEAR_TEXT)], {
        env: { SHIELDCORTEX_DISTILL_API_KEY: 'test', SHIELDCORTEX_DISTILL_BASE_URL: model.url, SHIELDCORTEX_DISTILL_MODEL: 'm' },
      });
      expect(home.calls().map((c) => c.args.tags)).toEqual([[...CALLER_TAGS['session end'], 'distill']]);
      expect(JSON.parse(String(home.rows('memories')[0].tags))).toEqual(expect.arrayContaining(['auto-extracted', 'distill']));
    } finally {
      await model.close();
    }
  }, 240_000);

  describe.each([0, 1] as const)('a call the server refuses, with exit code %i', (exit) => {
    it.each(CALLERS)('%s: is not a save, and the next try is sent again', async (caller) => {
      const home = make();
      const refuse: Step = { stub: { exit, override: { importance: 'sideways' } } };
      const first = await home.run([{ init: true }, refuse, home.step(caller, TEXT), home.step(caller, TEXT)]);
      expect(home.calls()).toHaveLength(2);
      expect(home.list()).toEqual([]);
      expect(home.rows('memories')).toEqual([]);
      expect(`${first.output}${first.messages.join()}`).not.toMatch(/Saved|failed to reach/);
      expectNothingSaved(home, caller, first.messages, 2);

      await home.run([{ stub: {} }, home.step(caller, TEXT)]);
      expect(home.rows('memories')).toHaveLength(1);
      expect(home.list()).toHaveLength(1);
    }, 240_000);
  });

  it.each(CALLERS)('%s: an answer that was cut off is not a save, and the next try is sent again', async (caller) => {
    const home = make();
    const whole = frameRecallBlock(
      '✓ Remembered: "Kettle"\n  ID: 1\n  Type: long_term\n  Category: note\n  Salience: 50%\n  Reason: general note',
    )!;
    const print = (text: string): Step => ({ stub: { exit: 0, behave: 'print', text } });
    const cut = await home.run([
      { init: true }, print(whole.slice(0, whole.indexOf('  Category: '))), home.step(caller, TEXT), home.step(caller, TEXT),
    ]);
    expect(home.calls()).toHaveLength(2);
    expect(home.list()).toEqual([]);
    expect(`${cut.output}${cut.messages.join()}`).not.toContain('Saved');
    expectNothingSaved(home, caller, cut.messages, 2, 'not-confirmed', 'ShieldCortex did not confirm the save');

    await home.run([print(whole), home.step(caller, TEXT)]);
    expect(home.calls()).toHaveLength(3);
    expect(home.list()).toHaveLength(1);
  }, 240_000);

  it('every save gets 15 seconds', async () => {
    const home = make();
    await home.run([{ init: true }, { stub: { behave: 'print', text: '' } }, ...CALLERS.map((caller) => home.step(caller, TEXT))]);
    expect(home.calls()).toHaveLength(CALLERS.length);
    expect(home.limits()).toEqual(CALLERS.map(() => 15_000));
  }, 240_000);

  it('counts the saves of one session in one line', async () => {
    const home = make();
    const other = 'We decided to paint the bicycle shed door green so that visitors find it from the car park at night.';
    const { messages } = await home.run([{ init: true }, home.session('session end', [TEXT, other])]);
    expect(messages).toEqual([['🧠 ShieldCortex: Saved 2 memories from this session.']]);
    expect(home.rows('memories')).toHaveLength(2);
  }, 240_000);
});

// ==================== THE LIST OF SAVED TEXTS ====================

/** One entry of the list, as the hook and the plugin write it. */
function listEntry(text: string): Record<string, unknown> {
  const normalized = text.toLowerCase().replace(/[^a-z0-9\s]/g, ' ').replace(/\s+/g, ' ').trim();
  const words = normalized.split(' ').filter((w) => w.length >= 3);
  const token = (t: string): string => createHash('sha1').update(t).digest('hex').slice(0, 12);
  return {
    hash: createHash('sha256').update(normalized).digest('hex').slice(0, 24),
    tokenHashes: [...new Set(words.flatMap((w, i) => (i < words.length - 1 ? [token(w), token(`${w}_${words[i + 1]}`)] : [token(w)])))],
    title: 'Kettle', category: 'note', createdAt: '2026-01-01T00:00:00.000Z',
  };
}

(process.platform === 'win32' ? describe.skip : describe)('the list of saved texts', () => {
  const variants = CALLERS.flatMap((caller) => [[caller, 'the same text', TEXT], [caller, 'nearly the same text', NEAR_TEXT]] as const);

  it.each(variants)('%s: an older list with %s does not stop the save, and stays as it is', async (caller, _label, listed) => {
    const home = make();
    const old = `${JSON.stringify([listEntry(storedText(caller, listed))])}\n`;
    fs.writeFileSync(home.file('.shieldcortex', OLD_LIST_FILE), old);
    const { messages } = await home.run([{ init: true }, home.step(caller, TEXT)]);
    expect(messages.flat()).not.toContain('🧠 Already remembered.');
    expect(home.rows('memories')).toHaveLength(1);
    expect(home.list()).toHaveLength(1);
    expect(fs.readFileSync(home.file('.shieldcortex', OLD_LIST_FILE), 'utf8')).toBe(old);
  }, 240_000);

  it.each([['the same text', TEXT], ['nearly the same text', NEAR_TEXT]])('the same entry on the current list does stop it: %s', async (_label, listed) => {
    const home = make();
    fs.writeFileSync(
      home.file('.shieldcortex', LIST_FILE),
      JSON.stringify(CALLERS.map((caller) => listEntry(storedText(caller, listed)))),
    );
    const { messages } = await home.run([{ init: true }, ...CALLERS.map((caller) => home.step(caller, TEXT))]);
    expect(messages).toEqual(CALLERS.map((caller) => (caller === 'keyword' ? ['🧠 Already remembered.'] : [])));
    expect(home.calls()).toEqual([]);
  }, 240_000);

  it('a text saved by the hook is known to the plugin', async () => {
    const home = make();
    await home.run([{ init: true }, home.step('session end', TEXT)]);
    expect(home.list()).toHaveLength(1);
    await home.run([home.step('plugin', TEXT)]);
    expect(home.calls()).toHaveLength(1);
  }, 240_000);

  it('starting the hook and the plugin with a filled older list sends nothing', async () => {
    const home = make();
    fs.writeFileSync(home.file('.shieldcortex', OLD_LIST_FILE), JSON.stringify([listEntry(TEXT)]));
    await home.run([
      { init: true }, { load: 'hook' }, { load: 'plugin' },
      { event: { type: 'agent', action: 'bootstrap', context: { bootstrapFiles: [] } } },
    ]);
    expect(fs.existsSync(home.file('calls.jsonl'))).toBe(false);
    expect(home.rows('memories')).toEqual([]);
    expect(home.list()).toEqual([]);
  }, 240_000);
});
