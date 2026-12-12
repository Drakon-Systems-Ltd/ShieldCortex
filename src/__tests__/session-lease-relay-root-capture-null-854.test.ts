import { describe, expect, it } from '@jest/globals';
import * as crossPlane from '../defence/iron-dome/session-lease-cross-plane.js';

/**
 * #854 relay, fold r2 (Sol B1): a capture that determines no root (here: an
 * entry with no OpenClaw package above it) is kept as null for the process
 * lifetime — later calls, even with a usable entry and a matching caller
 * frame, do not replace it — and the relay is then never recognised. Own
 * file: the capture is process-lifetime module state. Injected filesystem:
 * portable.
 */
const fns = crossPlane as unknown as Record<string, unknown>;
const capture = (...a: unknown[]) => (fns.captureOpenClawInstallRootFrom as (...x: unknown[]) => unknown)(...a);
const captureBarrel = (...a: unknown[]) => (fns.captureOpenClawInstallRoot as (...x: unknown[]) => unknown)(...a);

describe('#854 relay — a capture that finds no root stays null', () => {
  it('captured as null; a later call with an OpenClaw entry and frame does not replace it', () => {
    const none = { realpath: (p: string) => p, readFile: () => { throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' }); } };
    expect(capture(['/srv/app/dist/loader.mjs'], '/srv/app/main.js', none)).toBeNull();
    const oc = { realpath: (p: string) => p, readFile: () => JSON.stringify({ name: 'openclaw' }) };
    expect(capture(['/opt/oc/dist/setup-registry.mjs'], '/opt/oc/openclaw.mjs', oc)).toBeNull();
    expect(captureBarrel(['/opt/oc/dist/setup-registry.mjs'])).toBeNull();
  });
});
