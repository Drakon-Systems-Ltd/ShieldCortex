/**
 * PR A r24: plugin copies for the managed-pin fixtures, generated from the
 * metadata this CLI embeds (src/integrations/openclaw-plugin-metadata.generated.ts,
 * itself generated from plugins/openclaw). A copy written at this CLI's own
 * plugin version equals that metadata exactly, so it is certifiable; any other
 * version (or an `extra` that changes a compared field) is not.
 */
import {
  EMBEDDED_OPENCLAW_PLUGIN_MANIFEST,
  EMBEDDED_OPENCLAW_PLUGIN_PACKAGE,
} from '../../integrations/openclaw-plugin-metadata.generated.js';

type Json = Record<string, unknown>;

/** This CLI's own plugin version, as embedded. */
export const EMBEDDED_PLUGIN_VERSION: string = EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.version;

/** The copy's package.json: the compared keys (`name`, `version`, `openclaw`) as embedded, plus `main`. */
export function pluginPackageObject(version: string = EMBEDDED_PLUGIN_VERSION, extra: Json = {}): Json {
  return {
    name: EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.name,
    main: './dist/index.js',
    openclaw: JSON.parse(JSON.stringify(EMBEDDED_OPENCLAW_PLUGIN_PACKAGE.openclaw)) as Json,
    version,
    ...extra,
  };
}

/** The copy's openclaw.plugin.json: the embedded manifest at `version`. */
export function pluginManifestObject(version: string = EMBEDDED_PLUGIN_VERSION, extra: Json = {}): Json {
  return { ...(JSON.parse(JSON.stringify(EMBEDDED_OPENCLAW_PLUGIN_MANIFEST)) as Json), version, ...extra };
}

export const pluginPackageText = (version?: string, extra?: Json): string => JSON.stringify(pluginPackageObject(version, extra));
export const pluginManifestText = (version?: string, extra?: Json): string => JSON.stringify(pluginManifestObject(version, extra));
