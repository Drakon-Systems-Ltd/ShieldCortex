import { expect, it } from '@jest/globals';
import { autoApproveCovers } from '../interceptor.js';

it.each(['egress', 'network_egress'])('#1276 mixed approval %s', grant => {
  const v = { family: 'exec', action: 'network_egress', signals: ['env-credential-egress'] };
  expect(autoApproveCovers([grant], v)).toBe(true);
  expect(autoApproveCovers([grant], { ...v, signals: [...v.signals, 'sudo'] })).toBe(false);
});
