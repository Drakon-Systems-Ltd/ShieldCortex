import { Script } from 'node:vm';
import { dirname, join, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import plugin, { __resetConfigStateForTest, __setCallSiteFileReaderForTest, __setDefenceModuleForTest } from '../index.js';

/**
 * #854 relay: the relay exception's install root is captured once, at plugin
 * registration (gateway start), through the defence module's
 * captureOpenClawInstallRoot — not per proof. register() hands it V8's
 * reported file name of its IMMEDIATE host caller (the first frame after the
 * plugin's own frames, in stack order) as a one-element list, read
 * synchronously from V8's call sites; later frames are never passed on. The
 * stack override is restored after register(), even when the read throws. A
 * metadata or setup pass is not a plugin load and captures nothing.
 *
 * The frames here are vm.Script file names: V8 reports the name it was given
 * (nothing is read from disk). That exercises the plumbing only, not origin.
 */
const PLUGIN_DIR = dirname(dirname(fileURLToPath(import.meta.url)));
/** Where a stand-in OpenClaw dispatcher "lives". */
const FAKE_LOADER = '/opt/oc/lib/node_modules/openclaw/dist/setup-registry-test.mjs';
const OTHER_CALLER = '/srv/other/lib/node_modules/openclaw/dist/other-caller.mjs';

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

/** Run `fn` from a function whose frame reports `filename` as its file. */
function callVia(filename: string, fn: () => void): void {
  const hop = new Script('(function hop(f) { f(); })', { filename }).runInThisContext() as (f: () => void) => void;
  hop(fn);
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

  it('a full register() captures once, with exactly one caller file; a second register() does not capture again', () => {
    register(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
    const [frames] = capture.mock.calls[0];
    expect(Array.isArray(frames)).toBe(true);
    expect(frames).toHaveLength(1);
    expect(typeof frames[0]).toBe('string');
    register(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
  });

  it("the immediate host caller's file is passed: register() called from an OpenClaw dist file reports exactly that file", () => {
    registerFromLoader(makeApi());
    expect(capture).toHaveBeenCalledTimes(1);
    expect(capture.mock.calls[0][0]).toEqual([FAKE_LOADER]);
  });

  it('only the immediate caller counts: a deeper OpenClaw dist frame is never passed on', () => {
    callVia(FAKE_LOADER, () => callVia(OTHER_CALLER, () => register(makeApi())));
    expect(capture.mock.calls[0][0]).toEqual([OTHER_CALLER]);
  });

  it("an own-directory frame is present and skipped (control); a sibling directory sharing the name as a prefix is not own", () => {
    const own = join(PLUGIN_DIR, 'own-wrapper.mjs');
    callVia(FAKE_LOADER, () => callVia(own, () => register(makeApi())));
    expect(capture.mock.calls[0][0]).toEqual([FAKE_LOADER]);

    __resetConfigStateForTest();
    const sibling = `${PLUGIN_DIR}-sibling${sep}wrapper.mjs`;
    callVia(FAKE_LOADER, () => callVia(sibling, () => register(makeApi())));
    expect(capture.mock.calls[1][0]).toEqual([sibling]);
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
      expect(capture.mock.calls[0][0]).toEqual([FAKE_LOADER]);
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
