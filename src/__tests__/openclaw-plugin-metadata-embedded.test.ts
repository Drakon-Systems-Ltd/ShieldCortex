/**
 * PR A r24: the managed-pin check certifies a selected OpenClaw plugin copy
 * only when its metadata equals this CLI's own plugin exactly. The root
 * package does not ship plugins/openclaw/, so that metadata is embedded in
 * src/integrations/openclaw-plugin-metadata.generated.ts by
 * scripts/sync-plugin-version.mjs. This pins the embedded copy to the repo
 * files, so the two cannot drift (`node scripts/sync-plugin-version.mjs`
 * regenerates it; its --check mode, run by prepublishOnly, refuses drift).
 */
import fs from 'fs';
import path from 'path';
import {
  EMBEDDED_OPENCLAW_PLUGIN_MANIFEST,
  EMBEDDED_OPENCLAW_PLUGIN_PACKAGE,
} from '../integrations/openclaw-plugin-metadata.generated.js';

const pluginDir = path.join(process.cwd(), 'plugins', 'openclaw');
const readJson = (file: string): Record<string, unknown> => JSON.parse(fs.readFileSync(path.join(pluginDir, file), 'utf-8')) as Record<string, unknown>;

describe('PR A r24: the embedded plugin metadata is plugins/openclaw exactly', () => {
  it('the embedded manifest deep-equals plugins/openclaw/openclaw.plugin.json', () => {
    expect(EMBEDDED_OPENCLAW_PLUGIN_MANIFEST).toEqual(readJson('openclaw.plugin.json'));
  });
  it('the embedded package keys are exactly name, version and openclaw, and equal plugins/openclaw/package.json', () => {
    const pkg = readJson('package.json');
    expect(Object.keys(EMBEDDED_OPENCLAW_PLUGIN_PACKAGE).sort()).toEqual(['name', 'openclaw', 'version']);
    expect(EMBEDDED_OPENCLAW_PLUGIN_PACKAGE).toEqual({ name: pkg.name, version: pkg.version, openclaw: pkg.openclaw });
  });
  it('the plugin package, its manifest and the root package are one version (scripts/sync-plugin-version.mjs keeps them in lockstep)', () => {
    const root = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf-8')) as { version: string };
    expect(EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.version).toBe(root.version);
    expect(EMBEDDED_OPENCLAW_PLUGIN_MANIFEST.version).toBe(root.version);
  });
  it('the root package does not ship plugins/openclaw (so the metadata must be embedded)', () => {
    const root = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf-8')) as { files: string[] };
    expect(root.files.some((f) => f === 'plugins/openclaw' || f.startsWith('plugins/openclaw/'))).toBe(false);
  });
});
