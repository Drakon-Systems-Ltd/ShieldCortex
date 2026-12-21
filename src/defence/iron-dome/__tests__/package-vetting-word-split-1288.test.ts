import { describe, expect, it } from '@jest/globals';
import { parseInstallCommands, type PackageRef } from '../package-vetting.js';

/**
 * A shell's default word split is space, tab and newline. Other whitespace
 * stays inside the word. These rows pin that the install parser agrees,
 * so it does not name a different package than the command runs.
 * A newline is a new command, not another word of the same npx invocation.
 */
const names = (command: string): string[] => parseInstallCommands(command).map((ref: PackageRef) => ref.name);

const NOT_A_BREAK = [
  '\u00a0',
  '\u1680',
  '\u2000',
  '\u200a',
  '\u3000',
  '\ufeff',
  '\r',
  '\v',
  '\f',
] as const;

describe('package install words follow the shell default breaks (#1288)', () => {
  it.each(NOT_A_BREAK)('keeps a flag value together on %p and names the package that runs', (ch) => {
    expect(names(`npx --foo=${ch}left-pkg right-pkg`)).toEqual(['right-pkg']);
  });

  it('a registry value glued by an ideographic space still names the package and the other registry', () => {
    const refs = parseInstallCommands('npx --registry=\u3000https://x.example/ right-pkg');
    expect(refs.map((ref: PackageRef) => ref.name)).toEqual(['right-pkg']);
    expect(refs[0]?.customIndex).toBe(true);
  });

  it('still splits on space and tab, and a newline starts a new command', () => {
    expect(names('npx left-pkg')).toEqual(['left-pkg']);
    expect(names('npx\tleft-pkg')).toEqual(['left-pkg']);
    expect(names('npx\nleft-pkg')).toEqual([]);
  });

  it('a hash after non-shell whitespace stays in the flag value, so the package that runs is still named', () => {
    expect(names('npx --foo=\u3000#not-a-comment right-pkg')).toEqual(['right-pkg']);
    expect(names('npx --foo=\u00a0#not-a-comment right-pkg')).toEqual(['right-pkg']);
    expect(names('npx --foo=\r#not-a-comment right-pkg')).toEqual(['right-pkg']);
  });

  it('a hash after a real space or tab is still a comment', () => {
    expect(names('npx left-pkg # right-pkg')).toEqual(['left-pkg']);
    expect(names('npx left-pkg\t# right-pkg')).toEqual(['left-pkg']);
  });
});
