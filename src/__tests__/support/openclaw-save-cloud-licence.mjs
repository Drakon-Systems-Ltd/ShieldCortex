/**
 * Loaded first by the processes of the OpenClaw save Cloud suite. Sending
 * memories to Cloud needs a team licence, and a test has none: the licence check
 * answers yes here. All rules on WHAT may be sent stay the real ones. The other
 * Cloud suites replace the same function (quarantine-cloud-harness.ts).
 */
import { register } from 'node:module';
import { isMainThread } from 'node:worker_threads';
import { countRequests } from './openclaw-save-requests.mjs';

if (isMainThread) countRequests(process.env.HOME);

register(`data:text/javascript,${encodeURIComponent(`
  export async function load(url, context, nextLoad) {
    const loaded = await nextLoad(url, context);
    if (!url.endsWith('/dist/license/gate.js')) return loaded;
    const source = String(loaded.source);
    const changed = source.replace(/export function isFeatureEnabled\\([^)]*\\) \\{/, '$& return true;');
    if (changed === source) throw new Error('isFeatureEnabled was not found');
    return { ...loaded, source: changed };
  }
`)}`);
