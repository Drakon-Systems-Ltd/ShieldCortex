/**
 * PR A r14: OpenClaw 2026.12.2 install-index fixtures that pass OpenClaw's own
 * index schema (`InstalledPluginIndexSchema`,
 * installed-plugin-index-store-7b12q3Yq.mjs:5), which the managed-pin check
 * now holds every index to. The tests' own fields (records, the roster's
 * `pluginId` / `rootDir` / `enabled`, `generatedAtMs`, ...) are kept as given;
 * only the fields the schema requires and a test leaves out are filled with
 * the values a real OpenClaw writes for a global npm install:
 *  - the index envelope: `version: 1`, `hostContractVersion`,
 *    `compatRegistryVersion`, `migrationVersion: 1`, `policyHash`,
 *    `generatedAtMs`, `diagnostics: []`;
 *  - a roster row: `manifestPath` (its `openclaw.plugin.json`),
 *    `manifestHash`, `origin: 'global'`, `startup`, `compat: []`.
 * A field a test sets (including to a wrong value, on purpose) is never
 * replaced.
 */
import path from 'path';

const ENVELOPE_DEFAULTS = {
  version: 1,
  hostContractVersion: '2026.12.2',
  compatRegistryVersion: 'fixture-compat',
  migrationVersion: 1,
  policyHash: 'fixture-policy',
  generatedAtMs: 1,
  diagnostics: [] as unknown[],
};

/** A roster row with the schema's required fields filled where the test left them out. */
export function rosterRow<T extends Record<string, unknown>>(row: T): T & Record<string, unknown> {
  const rootDir = typeof row.rootDir === 'string' ? row.rootDir : '/fixture';
  return {
    manifestPath: path.join(rootDir, 'openclaw.plugin.json'),
    manifestHash: 'fixture-manifest-hash',
    origin: 'global',
    startup: { sidecar: false, memory: false, agentHarnesses: [] },
    compat: [],
    ...row,
  };
}

/** An index object (the `index` of `{ revision, index }`) with the envelope and roster filled. */
export function nativeIndex<T extends Record<string, unknown>>(index: T): T & Record<string, unknown> {
  const plugins = Array.isArray(index.plugins)
    ? index.plugins.map((p: unknown) => (p && typeof p === 'object' && !Array.isArray(p) ? rosterRow(p as Record<string, unknown>) : p))
    : index.plugins;
  return { ...ENVELOPE_DEFAULTS, ...index, ...(index.plugins !== undefined ? { plugins } : {}) };
}

/**
 * The columns OpenClaw's legacy `installed_plugin_index` table holds beyond the
 * JSON ones (managed-handoff-runtime.mjs:137239–137276 reads them to migrate
 * the row): SQL for the column list and the matching values.
 */
export const LEGACY_INDEX_EXTRA_COLUMNS =
  'version INTEGER, host_contract_version TEXT, compat_registry_version TEXT, migration_version INTEGER, policy_hash TEXT, diagnostics_json TEXT, updated_at_ms INTEGER';
export const LEGACY_INDEX_EXTRA_VALUES: readonly unknown[] = [1, '2026.12.2', 'fixture-compat', 1, 'fixture-policy', '[]', 1];
