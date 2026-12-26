import { describe, it, expect } from '@jest/globals';
import { parseInstallCommands } from '../package-vetting.js';

describe.each([
  'pip install %s', 'pip3 install %s', 'pipx install %s',
  'pipx install tool --preinstall %s', 'pipx run --spec %s tool',
])('#1293 — %s', (command) => {
  const refs = (req: string) => parseInstallCommands(command.replace('%s', `'${req}'`))
    .map((r) => [r.name, r.spec]);
  const base = command.includes('--preinstall') ? [['tool', null]] : [];

  it.each(['==1.0+a.zip', '==1.0+local.tar.gz', '===1.0+a.ZIP', '!=1.0+a.whl',
    '~=1.0+a.tgz', '>=1.0+a.zip', '<=1.0+a.zip', '<1.0+a.zip', '>1.0+a.zip'])('vets %s', (spec) => {
    const expected = [...base, ['evil-pkg', spec]];
    expect(refs(`evil-pkg${spec}`)).toEqual(expected);
    expect(refs(`evil-pkg[extra] ${spec}; python_version > "3"`)).toEqual(expected);
  });

  it.each(['pkg.ZIP', './pkg.zip', 'evil.Whl', 'evil.TGZ', 'dir/pkg.tar.gz',
    'https://example.org/pkg.zip'])('skips unpinned %s', (archive) => {
    expect(refs(archive)).toEqual(base);
  });
});
