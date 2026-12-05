import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import plugin, { __resetConfigStateForTest, __setDefenceModuleForTest } from '../index.js';

/**
 * #854 relay, fold r2 (Sol B1): the relay exception's install root is
 * captured once, at plugin registration (gateway start), through the
 * defence module's captureOpenClawInstallRoot — not per proof. A metadata or
 * setup pass is not a plugin load and captures nothing.
 */
function makeApi(loadMode?: string): Record<string, unknown> {
  const api: Record<string, unknown> = {
    id: 'shieldcortex-realtime',
    name: 'ShieldCortex Real-time Scanner',
    logger: { info: () => {}, warn: () => {} },
    on: () => {},
    registerCommand: () => {},
    runtime: { config: { current: () => ({}) } },
  };
  if (loadMode !== undefined) api.loadMode = loadMode;
  return api;
}

describe('#854 relay — the plugin captures the install root at registration', () => {
  let capture: jest.Mock<() => string | null>;

  beforeEach(() => {
    __resetConfigStateForTest();
    capture = jest.fn(() => null);
    __setDefenceModuleForTest({ captureOpenClawInstallRoot: capture } as never);
  });

  afterEach(() => {
    __setDefenceModuleForTest(undefined);
    __resetConfigStateForTest();
  });

  it('a full register() captures once; a second register() does not capture again', () => {
    (plugin.register as (api: unknown) => void)(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
    expect(capture).toHaveBeenCalledWith();
    (plugin.register as (api: unknown) => void)(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
  });

  it('a cli-metadata or setup-only pass captures nothing', () => {
    (plugin.register as (api: unknown) => void)(makeApi('cli-metadata'));
    (plugin.register as (api: unknown) => void)(makeApi('setup-only'));
    expect(capture).not.toHaveBeenCalled();
  });

  it('a capture that throws never breaks register()', () => {
    capture.mockImplementation(() => { throw new Error('boom'); });
    expect(() => (plugin.register as (api: unknown) => void)(makeApi())).not.toThrow();
    expect(capture).toHaveBeenCalledTimes(1);
  });
});
