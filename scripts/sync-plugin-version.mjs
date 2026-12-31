#!/usr/bin/env node

import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const thisFile = fileURLToPath(import.meta.url);
const repoRoot = path.resolve(path.dirname(thisFile), '..');

const checkOnly = process.argv.includes('--check');

const rootPkgPath = path.join(repoRoot, 'package.json');
const pluginPkgPath = path.join(repoRoot, 'plugins', 'openclaw', 'package.json');
const pluginManifestPath = path.join(repoRoot, 'plugins', 'openclaw', 'openclaw.plugin.json');

async function readJson(filePath) {
  const raw = await fs.readFile(filePath, 'utf-8');
  return { raw, value: JSON.parse(raw) };
}

async function writeJson(filePath, value) {
  const serialised = JSON.stringify(value, null, 2) + '\n';
  await fs.writeFile(filePath, serialised, 'utf-8');
}

const rootPkg = await readJson(rootPkgPath);
const rootVersion = rootPkg.value.version;

if (typeof rootVersion !== 'string' || rootVersion.length === 0) {
  console.error('[sync-plugin-version] root package.json has no version field');
  process.exit(1);
}

const targets = [
  { label: 'plugins/openclaw/package.json', path: pluginPkgPath },
  { label: 'plugins/openclaw/openclaw.plugin.json', path: pluginManifestPath },
];

let drifted = false;
let changed = false;

for (const target of targets) {
  const current = await readJson(target.path);
  const currentVersion = current.value.version;

  if (currentVersion === rootVersion) {
    console.log(`[sync-plugin-version] ${target.label} in sync at ${rootVersion}`);
    continue;
  }

  drifted = true;

  if (checkOnly) {
    console.error(
      `[sync-plugin-version] ${target.label} out of sync: ${currentVersion} != root ${rootVersion}`,
    );
    continue;
  }

  current.value.version = rootVersion;
  await writeJson(target.path, current.value);
  changed = true;
  console.log(
    `[sync-plugin-version] changed: ${target.label} from ${currentVersion} to ${rootVersion}`,
  );
}

// SKILL.md (the ClawHub skill) is YAML-frontmatter-in-markdown, not JSON, so it
// was never covered above — its metadata.version silently drifted (stuck at 4.41.0
// across several releases). Keep it aligned too. The regex matches the single
// `<indent>version: <value>` frontmatter line; `minVersion:` does not match (the
// char before "version" there is "n", not whitespace).
const skillMdPath = path.join(repoRoot, 'skills', 'shieldcortex', 'SKILL.md');
const SKILL_VERSION_RE = /^(\s+)version:[ \t]*(.+)$/m;
try {
  const raw = await fs.readFile(skillMdPath, 'utf-8');
  const match = raw.match(SKILL_VERSION_RE);
  if (!match) {
    console.error('[sync-plugin-version] skills/shieldcortex/SKILL.md: no metadata version line found');
    process.exit(1);
  }
  const currentVersion = match[2].trim();
  if (currentVersion === rootVersion) {
    console.log(`[sync-plugin-version] skills/shieldcortex/SKILL.md in sync at ${rootVersion}`);
  } else {
    drifted = true;
    if (checkOnly) {
      console.error(
        `[sync-plugin-version] skills/shieldcortex/SKILL.md out of sync: ${currentVersion} != root ${rootVersion}`,
      );
    } else {
      await fs.writeFile(skillMdPath, raw.replace(SKILL_VERSION_RE, `$1version: ${rootVersion}`), 'utf-8');
      changed = true;
      console.log(
        `[sync-plugin-version] changed: skills/shieldcortex/SKILL.md from ${currentVersion} to ${rootVersion}`,
      );
    }
  }
} catch (err) {
  console.error(`[sync-plugin-version] could not read skills/shieldcortex/SKILL.md: ${err.message}`);
  process.exit(1);
}

// PR A r24: the managed-pin check certifies a selected OpenClaw plugin copy
// only when its metadata equals this CLI's own plugin exactly. The root
// package does not ship plugins/openclaw/, so the expected metadata is
// embedded in src/ as a generated module. It is regenerated here, after the
// versions above are synced, and checked in --check mode (prepublishOnly), so
// the embedded copy cannot drift from plugins/openclaw/.
const embeddedPath = path.join(repoRoot, 'src', 'integrations', 'openclaw-plugin-metadata.generated.ts');
{
  const manifest = JSON.parse(await fs.readFile(pluginManifestPath, 'utf-8'));
  const pkg = JSON.parse(await fs.readFile(pluginPkgPath, 'utf-8'));
  const text = renderEmbeddedPluginMetadata(manifest, pkg);
  let current = null;
  try {
    current = await fs.readFile(embeddedPath, 'utf-8');
  } catch {
    current = null;
  }
  if (current === text) {
    console.log('[sync-plugin-version] src/integrations/openclaw-plugin-metadata.generated.ts in sync');
  } else {
    drifted = true;
    if (checkOnly) {
      console.error('[sync-plugin-version] src/integrations/openclaw-plugin-metadata.generated.ts out of sync with plugins/openclaw (run `node scripts/sync-plugin-version.mjs`)');
    } else {
      await fs.writeFile(embeddedPath, text, 'utf-8');
      changed = true;
      console.log('[sync-plugin-version] changed: src/integrations/openclaw-plugin-metadata.generated.ts');
    }
  }
}

// Keep both the MCP Registry server version and its npm package version aligned.
{
  const serverPath = path.join(repoRoot, 'server.json');
  const current = await readJson(serverPath);
  const server = current.value;
  const npmPackages = (server.packages || []).filter(
    (pkg) => pkg.registryType === 'npm' && pkg.identifier === rootPkg.value.name,
  );
  const inSync = server.version === rootVersion &&
    npmPackages.length > 0 &&
    npmPackages.every((pkg) => pkg.version === rootVersion);
  if (inSync) {
    console.log(`[sync-plugin-version] server.json in sync at ${rootVersion}`);
  } else {
    drifted = true;
    if (checkOnly) {
      console.error(`[sync-plugin-version] server.json out of sync with root ${rootVersion}`);
    } else {
      server.version = rootVersion;
      for (const pkg of npmPackages) pkg.version = rootVersion;
      await writeJson(serverPath, server);
      changed = true;
      console.log(`[sync-plugin-version] changed: server.json to ${rootVersion}`);
    }
  }
}

if (checkOnly && drifted) {
  process.exit(1);
}

if (!checkOnly && !changed) {
  console.log(`[sync-plugin-version] all plugin files already at ${rootVersion}`);
}

/**
 * The generated module: the plugin manifest as parsed, and from the plugin's
 * package.json exactly the keys the managed-pin certification compares —
 * `name`, `version` and the whole `openclaw` object.
 */
function renderEmbeddedPluginMetadata(manifest, pkg) {
  const pick = { name: pkg.name, version: pkg.version, openclaw: pkg.openclaw };
  return [
    '// GENERATED by scripts/sync-plugin-version.mjs from plugins/openclaw/openclaw.plugin.json',
    '// and plugins/openclaw/package.json. Do not edit; run `node scripts/sync-plugin-version.mjs`.',
    '// The managed-pin check certifies a selected copy only when its metadata equals this exactly.',
    '',
    `export const EMBEDDED_OPENCLAW_PLUGIN_MANIFEST: Readonly<Record<string, unknown>> = ${JSON.stringify(manifest, null, 2)};`,
    '',
    '/** From the plugin package.json, exactly the compared keys: `name`, `version`, `openclaw`. */',
    `export const EMBEDDED_OPENCLAW_PLUGIN_PACKAGE: Readonly<{ name: string; version: string; openclaw: Record<string, unknown> }> = ${JSON.stringify(pick, null, 2)};`,
    '',
  ].join('\n');
}
