import { expect, it } from '@jest/globals';
import { parseInstallCommands } from './fixtures/package-vetting-parser-main-482f30a9.js';

it('preserves the 482f30a9 oracle’s treatment of a bare --reg value as a package', () => {
  const refs = parseInstallCommands('npm install lodash --reg registry.npmjs.org');
  expect(refs.map(ref => ref.name)).toEqual(['lodash', 'registry.npmjs.org']);
});
