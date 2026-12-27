/**
 * The environment of a suite that opens a database: no setting of the machine
 * counts, sync is off and redaction is on. Call it before the product code is
 * imported. The result puts everything back.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';

export function pinEnvironment(): () => void {
  const previous = { ...process.env };
  const configDir = fs.mkdtempSync(path.join(os.tmpdir(), 'shieldcortex-suite-'));
  for (const name of Object.keys(process.env)) if (name.startsWith('SHIELDCORTEX_')) delete process.env[name];
  Object.assign(process.env, {
    SHIELDCORTEX_CONFIG_DIR: configDir, SHIELDCORTEX_PII_REDACTION: 'on', SHIELDCORTEX_SKIP_EMBEDDINGS: '1',
  });
  return () => {
    for (const name of Object.keys(process.env)) if (!(name in previous)) delete process.env[name];
    Object.assign(process.env, previous);
    fs.rmSync(configDir, { recursive: true, force: true });
  };
}
