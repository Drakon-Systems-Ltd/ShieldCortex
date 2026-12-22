import { expect, jest, it } from '@jest/globals';
import * as surfaces from '../command-model/block-surfaces.js';
import * as effects from '../command-model/effects.js';

const fail = (): never => { throw new Error('synthetic read failure'); };
jest.unstable_mockModule('../command-model/block-surfaces.js', () => ({ ...surfaces, normaliseCommandText: fail }));
jest.unstable_mockModule('../command-model/effects.js', () => ({ ...effects, credentialEgressForCommand: fail }));

it('retains the ordinary approval and benign decisions when extra readers throw', async () => {
  const { evaluateToolCall } = await import('../tool-action-guard.js');
  expect(evaluateToolCall('Bash', { command: 'sudo systemctl stop nginx' }).decision).toBe('require_approval');
  expect(evaluateToolCall('Bash', { command: 'echo public' }).decision).toBe('allow');
});
