import { describe, it, expect } from '@jest/globals';
import { parseInstallCommands } from '../package-vetting.js';

/**
 * #1293 round 4: the case-sensitive, specifier-aware archive rule is uv-only. pip and pipx keep the
 * earlier behaviour: a bare archive-suffixed token (any case) is a local file, not a registry name.
 */
const refs = (cmd: string) => parseInstallCommands(cmd).map((r) => [r.name, r.spec]);

describe('#1293 r4 — pip/pipx keep the case-insensitive archive skip', () => {
  it.each(['pkg.ZIP', 'evil.ZIP', 'evil.Whl', 'evil.TGZ'])('pip/pipx treat bare %s as a local file (no ref)', (p) => {
    expect(refs(`pip install ${p}`)).toEqual([]);
    expect(refs(`pip3 install ${p}`)).toEqual([]);
    expect(refs(`pipx install ${p}`)).toEqual([]);
    expect(refs(`pipx install some-tool --preinstall ${p}`)).toEqual([['some-tool', null]]);
    expect(refs(`pipx run --spec ${p} some-tool`)).toEqual([]);
  });

  it('uv paths still vet the unpinned upper-case name and the registry pin with a local version', () => {
    expect(refs('uvx --with evil.ZIP some-tool').map((r) => r[0])).toEqual(['some-tool', 'evil-zip']);
    expect(refs('uv tool install some-tool --with evil.ZIP').map((r) => r[0])).toEqual(['some-tool', 'evil-zip']);
    expect(refs('uv pip install evil.ZIP').map((r) => r[0])).toEqual(['evil-zip']);
    expect(refs('uv add evil.ZIP').map((r) => r[0])).toEqual(['evil-zip']);
    for (const req of ['evil-pkg==1.0+a.zip', "'evil-pkg==1.0+a.zip; python_version > \"3\"'"]) {
      expect(refs(`uvx --with ${req} some-tool`)).toEqual([['some-tool', null], ['evil-pkg', '==1.0+a.zip']]);
      expect(refs(`uv tool install some-tool --with ${req}`)).toEqual([['some-tool', null], ['evil-pkg', '==1.0+a.zip']]);
    }
  });
});
