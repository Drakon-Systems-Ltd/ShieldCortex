import { Script } from 'node:vm';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import plugin, { __resetConfigStateForTest, __setCallSiteFileReaderForTest, __setDefenceModuleForTest } from '../index.js';

/**
 * #854 relay: the relay exception's install root is captured once, at plugin
 * registration (gateway start), through the defence module's
 * captureOpenClawInstallRoot — not per proof. fold r3 (Sol r2 B1): register()
 * hands it the files of its caller frames, read synchronously from V8's call
 * sites (ShieldCortex's own plugin files left out), so the defence module can
 * require a frame of code loaded from the tree the entry names. The stack
 * override is restored after register(), even when the read throws. A
 * metadata or setup pass is not a plugin load and captures nothing.
 */
const PLUGIN_DIR = dirname(dirname(fileURLToPath(import.meta.url)));
/** Where a stand-in OpenClaw loader "lives": the frame's file name (V8 reports it as given; nothing is read from disk). */
const FAKE_LOADER = '/opt/oc/lib/node_modules/openclaw/dist/setup-registry-test.mjs';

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

const register = (api: unknown) => (plugin.register as (api: unknown) => void)(api);

/** register(), called synchronously from a function whose frame reports FAKE_LOADER as its file (OpenClaw's runPluginRegistration shape). */
function registerFromLoader(api: unknown): void {
  const call = new Script('(function runPluginRegistration(register, api) { register(api); })', { filename: FAKE_LOADER })
    .runInThisContext() as (r: (a: unknown) => void, a: unknown) => void;
  call(register, api);
}

describe('#854 relay — the plugin captures the install root at registration', () => {
  let capture: jest.Mock<(frames: readonly string[]) => string | null>;

  beforeEach(() => {
    __resetConfigStateForTest();
    capture = jest.fn((_frames: readonly string[]) => null);
    __setDefenceModuleForTest({ captureOpenClawInstallRoot: capture } as never);
  });

  afterEach(() => {
    __setCallSiteFileReaderForTest(undefined);
    __setDefenceModuleForTest(undefined);
    __resetConfigStateForTest();
  });

  it('a full register() captures once, with a list of caller files; a second register() does not capture again', () => {
    register(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
    const [frames] = capture.mock.calls[0];
    expect(Array.isArray(frames)).toBe(true);
    for (const f of frames) expect(typeof f).toBe('string');
    register(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
  });

  it("the caller's frame is passed: register() called from an OpenClaw dist file reports that file", () => {
    registerFromLoader(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
    expect(capture.mock.calls[0][0]).toContain(FAKE_LOADER);
  });

  it("ShieldCortex's own plugin files are left out (only other callers' files are passed)", () => {
    registerFromLoader(makeApi());
    const [frames] = capture.mock.calls[0];
    expect(Array.isArray(frames)).toBe(true);
    expect(frames.filter((f) => f === PLUGIN_DIR || f.startsWith(`${PLUGIN_DIR}/`))).toEqual([]);
  });

  describe('the stack override never leaks', () => {
    // Distinctive values set before register(), so a leak (even one left by
    // an earlier test) cannot match by accident; the originals come back after.
    const originalLimit = Error.stackTraceLimit;
    const originalPrepare = Error.prepareStackTrace;
    const sentinel = (err: Error, sites: NodeJS.CallSite[]) => `${err}\n${sites.map((s) => `    at ${s}`).join('\n')}`;
    beforeEach(() => {
      Error.stackTraceLimit = 7;
      Error.prepareStackTrace = sentinel;
    });
    afterEach(() => {
      Error.stackTraceLimit = originalLimit;
      Error.prepareStackTrace = originalPrepare;
    });

    it('the stack override is restored after register()', () => {
      registerFromLoader(makeApi());
      expect(Error.stackTraceLimit).toBe(7);
      expect(Error.prepareStackTrace).toBe(sentinel);
      expect(capture.mock.calls[0][0]).toContain(FAKE_LOADER);
    });

    it('the stack override is restored even when reading the frames throws; the capture then gets no frames', () => {
      __setCallSiteFileReaderForTest(() => { throw new Error('boom'); });
      expect(() => registerFromLoader(makeApi())).not.toThrow();
      expect(Error.stackTraceLimit).toBe(7);
      expect(Error.prepareStackTrace).toBe(sentinel);
      expect(capture).toHaveBeenCalledTimes(1);
      expect(capture).toHaveBeenCalledWith([]);
    });
  });

  it('a cli-metadata or setup-only pass captures nothing', () => {
    register(makeApi('cli-metadata'));
    register(makeApi('setup-only'));
    expect(capture).not.toHaveBeenCalled();
  });

  it('a capture that throws never breaks register()', () => {
    capture.mockImplementation(() => { throw new Error('boom'); });
    expect(() => register(makeApi())).not.toThrow();
    expect(capture).toHaveBeenCalledTimes(1);
  });
});
