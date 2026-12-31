/**
 * The words of a package removal, read through one table.
 *
 * `globalUninstallOfGuardFrom` answers for every start in a statement whether
 * the words from there on remove ShieldCortex globally. `reference` below reads
 * the words from one start on, word by word; both must give the same answer for
 * every start and every package manager.
 *
 * Nothing here is executed as a command: inputs are classifier data only.
 */
import { afterEach, describe, expect, it, jest } from '@jest/globals';
import * as guard from '../tool-action-guard.js';

const NAME = ['shield', 'cortex'].join('');
const SEED = 271_828;
const LISTS = 20_000;
const BASES = ['npm', 'NPM', 'yarn', 'Yarn', 'pnpm', 'bun', 'npx', 'corepack'];

const GUARD_PKG = /^(?:shieldcortex|@drakon-systems\/shieldcortex-realtime)(?:@.+)?$/i;
const GUARD_UNINSTALL_VERB = /^(?:uninstall|remove|rm|r|un|unlink)$/i;
const NPM_VALUE_OPTION = /^(?:--loglevel|--prefix|--registry|--userconfig|--globalconfig|--cache|--scope|--tag|--otp|--workspace|-w|--location|--include|--omit|--access|--audit-level|--depth|--fetch-retries|--maxsockets|--proxy|--https-proxy|--script-shell|--shell)$/i;
function stripTokDecor(tok: string): string {
  if ((tok.startsWith('"') && tok.endsWith('"')) || (tok.startsWith("'") && tok.endsWith("'"))) tok = tok.slice(1, -1);
  return tok.replace(/['"\\]/g, '');
}
function reference(rest: readonly string[], base: string): boolean {
  let verb: string | null = null;
  let isGlobal = false;
  let yarnGlobal = false;
  let pkgHit = false;
  for (let j = 0; j < rest.length; j++) {
    const a = rest[j];
    if (a === '--') { for (let k = j + 1; k < rest.length; k++) if (GUARD_PKG.test(stripTokDecor(rest[k]))) pkgHit = true; break; }
    if (a === '-g' || /^-[a-z]*g[a-z]*$/i.test(a)) { isGlobal = true; continue; }
    if (/^--global(?:=|$)/i.test(a)) { const v = a.split('=')[1]; isGlobal = v === undefined || !/^(?:false|0|no)$/i.test(v); continue; }
    if (/^--no-global$/i.test(a)) { isGlobal = false; continue; }
    if (/^--location=/i.test(a)) { isGlobal = /^--location=global$/i.test(a); continue; }
    if (NPM_VALUE_OPTION.test(a)) { if (a.toLowerCase() === '--location') isGlobal = /^global$/i.test(rest[j + 1] ?? ''); j++; continue; }
    if (a.startsWith('-')) continue;
    if (verb === null) {
      if (a.toLowerCase() === 'global' && /^(?:yarn|pnpm|bun)$/i.test(base)) { yarnGlobal = true; continue; }
      verb = a;
      continue;
    }
    if (GUARD_PKG.test(stripTokDecor(a))) pkgHit = true;
  }
  return verb !== null && GUARD_UNINSTALL_VERB.test(verb) && (isGlobal || yarnGlobal) && pkgHit;
}

/** Compares every start in `words` behind every base; returns how many answers were yes. */
function assertSame(words: readonly string[]): { yes: number; no: number } {
  const from = guard.globalUninstallOfGuardFrom(words);
  let yes = 0;
  let no = 0;
  for (let start = 0; start <= words.length; start++) {
    const rest = words.slice(start);
    for (const base of BASES) {
      const want = reference(rest, base);
      const got = from(start, base);
      if (got !== want) expect({ words, start, base, answer: got }).toEqual({ words, start, base, answer: want });
      if (want) yes++; else no++;
    }
  }
  return { yes, no };
}

/** mulberry32: small, seeded, reproducible. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SCOPE = ['-g', '-G', '-fg', '-gf', '--global', '--GLOBAL', '--global=true', '--global=false', '--global=0', '--global=no', '--global=', '--global=x=y', '--no-global',
  '--location=global', '--location=GLOBAL', '--location=user', '--location=', '--location', '--LOCATION', 'global', 'Global'];
const OPTION = ['--prefix', '--prefix=/x', '-w', '-W', '--tag', '--scope', '--registry', '--silent', '-f', '-', '--', '--globalconfig', '--globals', '-1g', '-ggg', '-ggg1', '-agb', '-ag-b', '-g\n', '-ab'];
const VERB = ['uninstall', 'remove', 'rm', 'r', 'un', 'unlink', 'UnInstall', 'install', 'ls', 'uninstalls'];
const PACKAGE = [NAME, NAME, NAME.toUpperCase(), `${NAME}@latest`, `${NAME}@`, `"${NAME}"`, `'${NAME}'`, `\\${NAME}`, `@drakon-systems/${NAME}-realtime`, `@drakon-systems/${NAME}-realtime@1`, `${NAME}x`, `x${NAME}`];
const WORD = ['npm', '$X', 'x', '', '"', 'env', 'false'];

describe('package removal words: every start gives the answer of a reading from there on', () => {
  it('agrees on named word lists', () => {
    const lists = [
      [], ['uninstall'], ['uninstall', '-g', NAME], ['-g', 'uninstall', NAME], ['uninstall', NAME, '-g'], ['uninstall', NAME],
      // the first plain word is the verb and never the package
      [NAME, '-g'], [NAME, 'uninstall', '-g'], ['x', 'uninstall', '-g', NAME], ['uninstall', 'uninstall', '-g', NAME],
      // the last word about the scope counts
      ['-g', '--no-global', 'rm', NAME], ['--no-global', '-g', 'rm', NAME], ['-g', 'rm', NAME, '--global=false'], ['--global=false', 'rm', NAME, '-g'], ['-g', 'rm', NAME, '--location=user'],
      // an option with a value takes the next word with it
      ['--prefix', 'uninstall', '-g', NAME], ['--prefix', '--prefix', 'uninstall', '-g', NAME], ['uninstall', '-g', '--tag', NAME], ['-w', '-g', 'rm', NAME], ['rm', NAME, '-g', '--prefix'],
      ['--location', 'global', 'rm', NAME], ['--location', 'user', 'rm', '-g', NAME], ['-g', '--location', 'user', 'rm', NAME], ['rm', NAME, '-g', '--location'], ['--location', '--', 'rm', NAME, '-g'],
      // `global` as a word
      ['global', 'remove', NAME], ['global', 'global', 'remove', NAME], ['--no-global', 'global', 'remove', NAME], ['remove', 'global', NAME], ['global', NAME], ['global', '-g', 'remove', NAME],
      // behind `--`
      ['rm', '-g', '--', NAME], ['rm', '--', '-g', NAME], ['-g', '--', 'rm', NAME], ['rm', '-g', '--', '--', '--prefix', NAME], ['--', '-g', 'rm', NAME], ['global', '--', 'remove', NAME], ['rm', NAME, '--', '-g'],
    ];
    for (const words of lists) assertSame(words);
  });

  it(`agrees on ${LISTS} seeded word lists (seed ${SEED}); at least 5% of the lists hold a yes, at least 5% hold none`, () => {
    const next = rng(SEED);
    const pick = (l: readonly string[]): string => l[Math.floor(next() * l.length)]!;
    const some = (l: readonly string[], most: number): string[] => Array.from({ length: Math.floor(next() * (most + 1)) }, () => pick(l));
    let withYes = 0;
    for (let c = 0; c < LISTS; c++) {
      const words = next() < 0.4
        ? some([...SCOPE, ...OPTION, ...VERB, ...PACKAGE, ...WORD], 14)
        : [...some(WORD, 2), ...some([...SCOPE, ...OPTION], 3), pick(VERB), ...some([...SCOPE, ...OPTION], 3), pick(PACKAGE), ...some([...SCOPE, ...OPTION, ...WORD], 2)];
      if (assertSame(words).yes > 0) withYes++;
    }
    // eslint-disable-next-line no-console
    console.log(`[removal words] lists with a yes ${withYes}, without ${LISTS - withYes}`);
    expect({ withYes, floors: withYes >= LISTS / 20 && LISTS - withYes >= LISTS / 20 }).toMatchObject({ floors: true });
  });
});

describe('package removal words: the words behind each command position', () => {
  it.each([
    [`npm uninstall -g ${NAME}`, true], [`$X uninstall -g ${NAME}`, true], [`env -S $X uninstall -g ${NAME}`, true],
    [`yarn global remove ${NAME}`, true], [`npm global remove ${NAME}`, false], [`$X global remove ${NAME}`, false],
    [`npm uninstall ${NAME}`, false], [`-g npm uninstall ${NAME}`, false], [`env -g npm uninstall ${NAME}`, false],
  ])('%s: %s', (command, held) => {
    expect((guard.evaluateToolCall('Bash', { command }).signals ?? []).includes('disable-action-guard')).toBe(held);
  });
});

describe('package removal words: one evaluation of a repeated unit', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  /** The regex tests that one evaluation makes. */
  const tests = (command: string): number => {
    const spy = jest.spyOn(RegExp.prototype, 'test');
    guard.evaluateToolCall('Bash', { command });
    const calls = spy.mock.calls.length;
    spy.mockRestore();
    return calls;
  };

  it.each([
    'env -S $X ', 'sudo -n $X ', 'nice -n5 $X ', 'xargs -r $X ', 'env -i npm ', 'env -S npx ',
    'env -S yarn ', 'env -i npm --prefix ', 'env -i yarn --location ',
  ])('%s', (unit) => {
    const counts = [100, 200, 400].map((n) => tests(unit.repeat(n) + NAME));
    const ratios = counts.slice(1).map((c, i) => Number((c / counts[i]!).toFixed(3)));
    expect({ counts, ratios, doubling: ratios.every((r) => r <= 2.2) }).toMatchObject({ doubling: true });
  });
});
