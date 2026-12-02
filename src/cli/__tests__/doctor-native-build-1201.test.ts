/**
 * #1201 — onnxruntime-node 1.24+ ships no darwin/x64 build. On an Intel Mac
 * @huggingface/transformers installs and resolves, then fails at import before
 * any model download. Doctor must say so on a fresh install, and must not
 * promise a download or a backfill that cannot happen.
 *
 * The default-probe cases build a private node_modules tree with the real
 * onnxruntime-node layout (main: dist/index.js, bin/napi-v6/<platform>/<arch>/)
 * and drive the unmocked probe through it. Nothing is imported or loaded.
 */
import Database from 'better-sqlite3';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { pathToFileURL } from 'url';
import { afterEach, describe, expect, it } from '@jest/globals';
import {
  checkModelCache,
  checkOptionalMlStack,
  checkSemanticCoverageAt,
  doctorExitCode,
  type OptionalMlNativeBindingProbe,
} from '../doctor.js';

const MISSING = 'missing optional dependency: @huggingface/transformers';
const scratch: string[] = [];
const noDb = path.join(os.tmpdir(), 'no-such-1201.db');

afterEach(() => {
  for (const dir of scratch.splice(0)) fs.rmSync(dir, { recursive: true, force: true });
});

function present(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1201-present-'));
  scratch.push(dir);
  const file = path.join(dir, 'transformers.node.mjs');
  fs.writeFileSync(file, 'export {};\n');
  return pathToFileURL(file).href;
}

const intelMac: OptionalMlNativeBindingProbe = () => ({ state: 'absent', target: 'darwin/x64', version: '1.30.0' });
const otherGap: OptionalMlNativeBindingProbe = () => ({ state: 'absent', target: 'linux/arm64', version: null });
const unknown: OptionalMlNativeBindingProbe = () => ({ state: 'unknown' });

/**
 * node_modules tree with transformers' ESM entry beside a real-shaped
 * onnxruntime-node. `bindings` lists the platform/arch dirs that get a
 * binding file; null omits bin/napi-v6 entirely.
 */
function installTree(bindings: string[] | null): (spec: string) => string {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1201-tree-'));
  scratch.push(root);
  const nm = path.join(root, 'node_modules');
  const entry = path.join(nm, '@huggingface', 'transformers', 'dist', 'transformers.node.mjs');
  fs.mkdirSync(path.dirname(entry), { recursive: true });
  fs.writeFileSync(entry, 'export {};\n');
  const ort = path.join(nm, 'onnxruntime-node');
  fs.mkdirSync(path.join(ort, 'dist'), { recursive: true });
  fs.writeFileSync(path.join(ort, 'package.json'), JSON.stringify({ name: 'onnxruntime-node', version: '1.30.0', main: 'dist/index.js' }));
  fs.writeFileSync(path.join(ort, 'dist', 'index.js'), '');
  if (bindings) {
    fs.mkdirSync(path.join(ort, 'bin', 'napi-v6'), { recursive: true });
    for (const target of bindings) {
      const dir = path.join(ort, 'bin', 'napi-v6', ...target.split('/'));
      fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(path.join(dir, 'onnxruntime_binding.node'), '');
    }
  }
  return () => pathToFileURL(entry).href;
}

const here = `${process.platform}/${process.arch}`;
const elsewhere = here === 'plan9/x64' ? 'plan9/arm64' : 'plan9/x64';

describe('#1201 onnxruntime-node native build missing for this platform', () => {
  it('fresh Intel Mac install: the Optional ML stack row warns, names the platform, exit 0 (1 under --strict)', async () => {
    const row = await checkOptionalMlStack({ env: {}, resolve: present, nativeBinding: intelMac });
    expect(row.status).toBe('warn');
    expect(row.message).toContain('onnxruntime-node 1.30.0 has no native build for darwin/x64');
    expect(row.message).toMatch(/Intel Mac/);
    expect(row.message).toMatch(/keyword search/);
    expect(row.message).toMatch(/No model is downloaded/);
    expect(row.message).not.toContain(MISSING);
    expect(row.message).not.toMatch(/will download/);
    expect(row.fix).toMatch(/SHIELDCORTEX_SKIP_EMBEDDINGS=1/);
    expect(row.fix).toMatch(/No reinstall/);
    // x64 Node under Rosetta on Apple silicon reports darwin/x64 too, and arm64 Node fixes it.
    expect(row.fix).toMatch(/Rosetta/);
    expect(row.fix).toMatch(/arm64 Node/);
    expect(doctorExitCode([row])).toBe(0);
    expect(doctorExitCode([row], { strict: true })).toBe(1);
  });

  it('a gap on another platform advises a reinstall first', async () => {
    const row = await checkOptionalMlStack({ env: {}, resolve: present, nativeBinding: otherGap });
    expect(row.status).toBe('warn');
    expect(row.message).toContain('onnxruntime-node has no native build for linux/arm64');
    expect(row.message).not.toMatch(/Intel Mac/);
    expect(row.fix).toMatch(/^Reinstall/);
  });

  it('the intentional opt-out wins over a missing build', async () => {
    const row = await checkOptionalMlStack({
      env: { SHIELDCORTEX_SKIP_EMBEDDINGS: '1' },
      resolve: present,
      nativeBinding: intelMac,
    });
    expect(row.status).toBe('info');
    expect(row.message).toMatch(/intentionally disabled/);
    const cache = await checkModelCache({ env: { SHIELDCORTEX_SKIP_EMBEDDINGS: '1' }, resolve: present, nativeBinding: intelMac });
    expect(cache.message).toMatch(/intentionally disabled/);
  });

  it('an unknown layout claims nothing', async () => {
    const row = await checkOptionalMlStack({ env: {}, resolve: present, nativeBinding: unknown });
    expect(row.status).toBe('pass');
  });

  it('the Embeddings row does not promise a download that the failed import prevents', async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1201-cache-'));
    scratch.push(root);
    const row = await checkModelCache({ env: { SHIELDCORTEX_MODEL_DIR: root }, resolve: present, nativeBinding: intelMac });
    expect(row.label).toBe('Embeddings');
    expect(row.status).toBe('info');
    expect(row.message).toContain('no native build for darwin/x64');
    expect(row.message).toMatch(/Optional ML stack/);
    expect(row.message).not.toMatch(/will download/);
    expect(row.fix).toBeUndefined();
  });

  it('Semantic coverage does not recommend a backfill that cannot load the model', async () => {
    const row = await checkSemanticCoverageAt(noDb, { env: {}, resolve: present, nativeBinding: intelMac });
    expect(row.status).toBe('pass');
    expect(row.fix).toBeUndefined();
    expect(row.message).toContain('no native build for darwin/x64');
    expect(row.message).not.toMatch(/embed-backfill|would download/);
    // No database: no count, and nothing worse than the skip.
    expect(row.message).not.toMatch(/have no vector/);
  });

  it('Semantic coverage keeps the vectorless count, informational only, on an upgrade', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1201-db-'));
    scratch.push(dir);
    const dbPath = path.join(dir, 'memories.db');
    const db = new Database(dbPath);
    db.exec('CREATE TABLE memories (id INTEGER PRIMARY KEY, embedding BLOB)');
    const insert = db.prepare('INSERT INTO memories (embedding) VALUES (?)');
    insert.run(Buffer.from([1, 2, 3, 4]));
    for (let i = 0; i < 3; i++) insert.run(null);
    db.close();

    const row = await checkSemanticCoverageAt(dbPath, { env: {}, resolve: present, nativeBinding: intelMac });
    expect(row.status).toBe('pass');
    expect(row.fix).toBeUndefined();
    expect(row.message).toContain('coverage skipped');
    expect(row.message).toContain('3 of 4 memories have no vector');
    expect(row.message).not.toMatch(/embed-backfill|would download|INVISIBLE/);
  });

  /**
   * The version comes from onnxruntime-node's package.json and is display text
   * only. A bounded semver-shaped value is shown; anything else is omitted, with
   * no fallback that echoes the raw string, so junk metadata cannot swamp the
   * warning.
   */
  it('shows a bounded semver version, and omits an overlong or junk one entirely', async () => {
    const withVersion = (version: string): OptionalMlNativeBindingProbe =>
      () => ({ state: 'absent', target: 'darwin/x64', version });

    const pre = await checkOptionalMlStack({ env: {}, resolve: present, nativeBinding: withVersion('1.31.0-dev.20261201') });
    expect(pre.message).toContain('onnxruntime-node 1.31.0-dev.20261201 has no native build for darwin/x64');

    const overlong = '1.30.0-' + 'a'.repeat(5000);
    const junk = ['latest', '1.30', '1.30.0 extra words', '1.30.0\nNEXT', '12345.0.0', '1.30.0-' + 'b'.repeat(41), overlong];
    for (const version of junk) {
      const row = await checkOptionalMlStack({ env: {}, resolve: present, nativeBinding: withVersion(version) });
      expect(row.status).toBe('warn');
      expect(row.message).toContain('onnxruntime-node has no native build for darwin/x64');
      expect(row.message).not.toContain(version);
      const cache = await checkModelCache({ env: {}, resolve: present, nativeBinding: withVersion(version) });
      expect(cache.message).toContain('onnxruntime-node has no native build for darwin/x64');
      expect(cache.message).not.toContain(version);
    }
    const long = await checkOptionalMlStack({ env: {}, resolve: present, nativeBinding: withVersion(overlong) });
    expect(long.message).not.toContain('aaaa');
    expect(long.message.length).toBeLessThan(2000);
  });

  describe('default probe on a real-shaped install tree', () => {
    it('binding missing for this platform: warn with this platform named', async () => {
      const row = await checkOptionalMlStack({ env: {}, resolve: installTree([elsewhere]) });
      expect(row.status).toBe('warn');
      expect(row.message).toContain(`onnxruntime-node 1.30.0 has no native build for ${here}`);
      const cache = await checkModelCache({ env: {}, resolve: installTree([elsewhere]) });
      expect(cache.message).not.toMatch(/will download/);
    });

    it('binding present for this platform: pass', async () => {
      const row = await checkOptionalMlStack({ env: {}, resolve: installTree([here]) });
      expect(row.status).toBe('pass');
    });

    it('no bin/napi-v6 at all is an unknown layout, not a missing build', async () => {
      const row = await checkOptionalMlStack({ env: {}, resolve: installTree(null) });
      expect(row.status).toBe('pass');
    });
  });
});
