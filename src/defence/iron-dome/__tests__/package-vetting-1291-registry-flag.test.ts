import { describe, it, expect } from '@jest/globals';
import { parseInstallCommands, parseMcpServerEntry, registryOptionSeen } from '../package-vetting.js';

/**
 * #1291 slice 1: the npm installer parser records, per invocation, that a registry option was seen,
 * read by `parseNpmArgv` itself (key `registry`) and not by a second regex over the raw words. No env
 * handling here: this only pins what the parser reports so a later gate can use it.
 */
const pub = 'https://registry.npmjs.org/';
const pkg = 'fixture-tool@1.0.0';
const seen = (refs: ReturnType<typeof parseInstallCommands>) => refs.map(registryOptionSeen);

describe('#1291 s1 — parser-owned registry-option flag', () => {
  it('is set for the spellings parseNpmArgv resolves to the registry option', () => {
    // Leading dashes are stripped to any depth; `reg` is a shorthand; `NO-` is case-folded by the parser.
    expect(seen(parseInstallCommands(`npx ---registry=${pub} -y ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`npx --NO-registry -y ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`npx --reg ${pub} -y ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`npx --registry=${pub} -y ${pkg}`))).toEqual([true]);
    expect(seen(parseMcpServerEntry({ command: 'npx', args: [`---registry=${pub}`, '-y', pkg] }))).toEqual([true]);
    expect(seen(parseMcpServerEntry({ command: 'npx', args: ['--NO-registry', '-y', pkg] }))).toEqual([true]);
  });

  it('--no-no-registry: the parser still resolves it to the registry option (negated), so the flag is set', () => {
    // Observed: one ref is produced (not zero) and parseNpmArgv reads the key as `registry`, negated.
    const refs = parseInstallCommands(`npx --no-no-registry -y ${pkg}`);
    expect(refs).toHaveLength(1);
    expect(seen(refs)).toEqual([true]);
  });

  it('is set through npm exec and npm install', () => {
    expect(seen(parseInstallCommands(`npm exec --registry=${pub} -y ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`npm exec ---registry=${pub} -- ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`npm install ---registry=${pub} ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`npm exec --package=${pkg} --reg ${pub} -- tool`))).toEqual([true]);
  });

  it('is set for the quoted and escaped spellings inside bash -c / sh -c / bash -lc', () => {
    const spellings = [
      `npx '--registry=${pub}' -y ${pkg}`,
      `npx "--registry=${pub}" -y ${pkg}`,
      `npx "--registry" ${pub} -y ${pkg}`,
      `npx \\--registry=${pub} -y ${pkg}`,
      `npx --'registry'=${pub} -y ${pkg}`,
      `npx --re""gistry=${pub} -y ${pkg}`,
    ];
    for (const sh of ['bash', 'sh']) {
      for (const s of spellings) {
        expect(seen(parseMcpServerEntry({ command: sh, args: ['-c', s] }))).toEqual([true]);
      }
    }
    for (const s of spellings) expect(seen(parseMcpServerEntry({ command: 'bash', args: ['-lc', s] }))).toEqual([true]);
  });

  it('is set on the pnpm / yarn / bunx path, which has its own flag scan', () => {
    expect(seen(parseInstallCommands(`pnpm add --registry=${pub} ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`pnpm --registry=${pub} add ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`pnpm --registry=${pub} dlx ${pkg}`))).toEqual([true]);
    expect(seen(parseInstallCommands(`bunx --registry=${pub} ${pkg}`))).toEqual([true]);
  });

  it('is not set for plain installs or when the word is only another program\'s argument', () => {
    expect(seen(parseInstallCommands(`npx -y ${pkg}`))).toEqual([false]);
    expect(seen(parseInstallCommands(`npm install ${pkg}`))).toEqual([false]);
    expect(seen(parseInstallCommands(`npm exec -y ${pkg}`))).toEqual([false]);
    expect(seen(parseInstallCommands(`pnpm add ${pkg}`))).toEqual([false]);
    expect(seen(parseInstallCommands(`yarn add ${pkg}`))).toEqual([false]);
    expect(seen(parseMcpServerEntry({ command: 'npx', args: ['-y', pkg] }))).toEqual([false]);
    expect(seen(parseMcpServerEntry({ command: 'bash', args: ['-c', `npx -y ${pkg}`] }))).toEqual([false]);
    // The literal-arg false positive: a regexp flag to grep is not an installer option.
    expect(seen(parseInstallCommands(`grep "--regexp=x"; npx -y ${pkg}`))).toEqual([false]);
    expect(seen(parseMcpServerEntry({ command: 'bash', args: ['-c', `grep "--regexp=x"; npx -y ${pkg}`] }))).toEqual([false]);
    // Another invocation's flag does not leak onto this one.
    expect(seen(parseInstallCommands(`npx --registry=${pub} -y a-tool; npx -y b-tool`))).toEqual([true, false]);
  });
});
