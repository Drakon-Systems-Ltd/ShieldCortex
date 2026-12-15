import { describe, expect, it } from '@jest/globals';
import { npmCommand, npxArgv, parseNpmArgv } from '../npm-cli-args.js';

describe('npm CLI argument parsing', () => {
  it.each(['--before', '--bef', '--enjoy-by', '-e'])(
    'keeps the date following %s out of the command and package names',
    (flag) => {
      const { options, remain } = parseNpmArgv([flag, '2024-01-01', 'i', 'demo']);
      expect(options).toEqual([
        { key: 'before', known: true, negated: false, value: '2024-01-01' },
      ]);
      expect(remain).toEqual(['i', 'demo']);
      expect(npmCommand(remain[0])).toBe('install');
    },
  );

  it('expands bundled switches without consuming the package name', () => {
    const { options, remain } = parseNpmArgv(['install', '-gD', '--no-audit', 'demo']);
    expect(options).toEqual([
      { key: 'global', known: true, negated: false },
      { key: 'save-dev', known: true, negated: false },
      { key: 'audit', known: true, negated: true },
    ]);
    expect(remain).toEqual(['install', 'demo']);
  });

  it('keeps the command and package after a long boolean cluster', () => {
    const { remain, options } = parseNpmArgv(['-' + 'g'.repeat(128), 'install', 'evil']);
    expect(remain).toEqual(['install', 'evil']);
    expect(options).toHaveLength(128);
  });

  it('leaves a long npx cluster intact for npm exec to expand before the package', () => {
    const cluster = '-' + 'g'.repeat(128);
    const args = npxArgv([cluster, 'evil']);
    expect(args).toEqual([cluster, 'evil']);
    expect(parseNpmArgv(['exec', ...args]).remain).toEqual(['exec', 'evil']);
  });

  it('expands a cluster beyond the variadic argument limit even with two words per switch', () => {
    const count = 100_000;
    const { options, remain } = parseNpmArgv(['-' + 'd'.repeat(count), 'i', 'demo']);
    expect(options).toHaveLength(count);
    expect(options.every(({ key, value }) => key === 'loglevel' && value === 'info')).toBe(true);
    expect(remain).toEqual(['i', 'demo']);
  });

  // Measure only the synchronous parser call in this Jest file's isolated realm.
  // Doubling input allows some slack over 2x, but not the old ~4x suffix work.
  it('rewrites an npx shorthand chain without repeatedly scanning the suffix', () => {
    function measure(count: number) {
      const input = ['-d='.repeat(count) + 'x'];
      const { split, indexOf } = String.prototype;
      let scanned = 0;
      let args: string[];
      try {
        // split visits the entire suffix; indexOf stops at the first '='.
        String.prototype.split = new Proxy(split, {
          apply(target, str, params) {
            if (params[0] === '=') scanned += str.length;
            return Reflect.apply(target, str, params);
          },
        });
        String.prototype.indexOf = function (search, position) {
          const at = indexOf.call(this, search, position);
          if (search === '=') scanned += at < 0 ? this.length : at + 1;
          return at;
        };
        args = npxArgv(input);
      } finally {
        String.prototype.split = split;
        String.prototype.indexOf = indexOf;
      }
      expect(args).toHaveLength(2 * count + 2);
      expect(args.slice(-4)).toEqual(['--loglevel', 'info', '--', 'x']);
      expect(scanned).toBeGreaterThan(0);
      return scanned;
    }

    const small = measure(256);
    expect(measure(512)).toBeLessThanOrEqual(2.5 * small);
  });

  it('expands many short clusters without repeatedly copying the remaining argv', () => {
    function measure(count: number) {
      const args = [...Array<string>(count).fill('-gD'), 'i', 'demo'];
      const { push, splice } = Array.prototype;
      let moved = 0;
      let result: ReturnType<typeof parseNpmArgv>;
      try {
        // The old expansion spliced off the unread tail and pushed it back each time.
        Array.prototype.splice = new Proxy(splice, {
          apply(target, array, params) {
            const removed = Reflect.apply(target, array, params);
            moved += removed.length;
            return removed;
          },
        });
        Array.prototype.push = function (...items) {
          moved += items.length;
          return push.apply(this, items);
        };
        result = parseNpmArgv(args);
      } finally {
        Array.prototype.push = push;
        Array.prototype.splice = splice;
      }
      const { options, remain } = result;
      expect(options).toHaveLength(2 * count);
      expect(options.every(({ key }, i) => key === (i % 2 ? 'save-dev' : 'global'))).toBe(true);
      expect(remain).toEqual(['i', 'demo']);
      expect(moved).toBeGreaterThan(0);
      return moved;
    }

    const small = measure(256);
    expect(measure(512)).toBeLessThanOrEqual(2.5 * small);
  });

  it('preserves inline equals and leaves option values unexpanded during npx rewriting', () => {
    expect(npxArgv(['--npm', 'old', '-p=a=b', '--shell=', '-c', '-d', '-g=', 'child']))
      .toEqual(['--package=a=b', '--script-shell=', '--call', '-d', '--global', '--', '', 'child']);
  });

  it('marks only positionals following unknown options without inline values', () => {
    const result = parseNpmArgv(['install', '--future', 'one', '--other=x', 'two']);
    expect(result.options).toEqual([
      { key: 'future', known: false, negated: false },
      { key: 'other', known: false, negated: false, value: 'x' },
    ]);
    expect(result.remain).toEqual(['install', 'one', 'two']);
    expect(result.afterUnknown).toEqual(new Set([1]));
  });

  it('treats everything after an explicit separator as positional', () => {
    const result = parseNpmArgv(['exec', '--', 'demo', '--before=yesterday']);
    expect(result.remain).toEqual(['exec', 'demo', '--before=yesterday']);
    expect(result.options).toEqual([]);
  });

  it('rewrites npx -p but leaves flags after the command for the child', () => {
    const args = npxArgv(['-p', 'demo@2', 'demo', '-p', 'child']);
    expect(args).toEqual(['--package', 'demo@2', '--', 'demo', '-p', 'child']);
    const { options, remain } = parseNpmArgv(args);
    expect(options).toEqual([
      { key: 'package', known: true, negated: false, value: 'demo@2' },
    ]);
    expect(remain).toEqual(['demo', '-p', 'child']);
  });

  it('does not guess an ambiguous command prefix', () => {
    expect(npmCommand('ex')).toBeUndefined();
    expect(npmCommand('exe')).toBe('exec');
  });
});
