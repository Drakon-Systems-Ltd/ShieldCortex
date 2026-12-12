import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import {
  resolveRealtimePluginInstallPath,
  readInstalledRealtimePluginVersion,
  resolveRealtimeProjectDir,
  findEoverrideRiskPins,
  findLatentEoverridePins,
  stripManagedPinsFromManifest,
  readRealtimePluginPolicy,
} from '../integrations/openclaw-plugin-state.js';
// PR A r5: read through the namespace so a checkout without the scope reader
// fails these tests by assertion, not at import.
import * as pluginState from '../integrations/openclaw-plugin-state.js';

type ScopeReader = (home: string, env: NodeJS.ProcessEnv, probe?: unknown) => unknown;
const scopeReader = (): ScopeReader => {
  const fn = (pluginState as Record<string, unknown>).resolveManagedPinScope;
  expect(typeof fn).toBe('function');
  return fn as ScopeReader;
};
// r7: the third argument is the home decision's host reads (ignored before r7).
const resolveManagedPinScope = (home: string, env: NodeJS.ProcessEnv, probe?: unknown): never => scopeReader()(home, env, probe) as never;
import { readManagedManifestAt } from '../integrations/openclaw-realtime-install.js';

/**
 * Regression (2026-06-09): OpenClaw 2026.6.1 moved authoritative plugin state
 * into a SQLite index and stopped updating the legacy `installs.json` `version`
 * field. After `openclaw plugins install @latest` bumped the realtime plugin to
 * 4.31.0 on disk, `installs.json` still read 4.30.2 — so `shieldcortex doctor`
 * (which read that field) wrongly reported "v4.30.2 installed, v4.31.0
 * available". The fix reads the ACTUAL on-disk package.json version (ground
 * truth — the code OpenClaw loads), not the stale registry field.
 */

const PKG_REL = path.join(
  'node_modules', '@drakon-systems', 'shieldcortex-realtime',
);

function makeHome(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'sc-ocstate-'));
}

/** Create an on-disk plugin install at a hashed projects dir, return installPath. */
function writeInstalledPackage(home: string, version: string, hash = 'abc123'): string {
  const installPath = path.join(home, '.openclaw', 'npm', 'projects', `drakon-systems-shieldcortex-realtime-${hash}`, PKG_REL);
  fs.mkdirSync(installPath, { recursive: true });
  fs.writeFileSync(path.join(installPath, 'package.json'), JSON.stringify({ name: '@drakon-systems/shieldcortex-realtime', version }));
  return installPath;
}

function writeInstalls(home: string, json: unknown): void {
  const dir = path.join(home, '.openclaw', 'plugins');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'installs.json'), JSON.stringify(json, null, 2));
}

describe('openclaw-plugin-state — on-disk version is ground truth', () => {
  let home: string;
  beforeEach(() => { home = makeHome(); });
  afterEach(() => { fs.rmSync(home, { recursive: true, force: true }); });

  it('reads the on-disk package.json version even when installs.json is STALE (the reported bug)', () => {
    const installPath = writeInstalledPackage(home, '4.31.0');
    // installs.json still records the OLD version + the correct installPath.
    writeInstalls(home, { installRecords: { 'shieldcortex-realtime': { version: '4.30.2', installPath } } });
    expect(readInstalledRealtimePluginVersion(home)).toBe('4.31.0');
  });

  it('resolves installPath from installs.json when present', () => {
    const installPath = writeInstalledPackage(home, '4.31.0');
    writeInstalls(home, { installRecords: { 'shieldcortex-realtime': { version: '4.30.2', installPath } } });
    expect(resolveRealtimePluginInstallPath(home)).toBe(installPath);
  });

  it('falls back to scanning the projects dir when installs.json lacks installPath (SQLite-only box)', () => {
    writeInstalledPackage(home, '4.31.0');
    // No installs.json at all — must still find the on-disk install.
    expect(readInstalledRealtimePluginVersion(home)).toBe('4.31.0');
  });

  it('falls back to the installs.json recorded version when no on-disk package resolves', () => {
    writeInstalls(home, { installRecords: { 'shieldcortex-realtime': { version: '4.29.0' } } });
    expect(readInstalledRealtimePluginVersion(home)).toBe('4.29.0');
  });

  it('returns null when nothing is installed or registered', () => {
    expect(resolveRealtimePluginInstallPath(home)).toBeNull();
    expect(readInstalledRealtimePluginVersion(home)).toBeNull();
  });

  it('does not throw on a malformed installs.json (returns null/scan fallback)', () => {
    fs.mkdirSync(path.join(home, '.openclaw', 'plugins'), { recursive: true });
    fs.writeFileSync(path.join(home, '.openclaw', 'plugins', 'installs.json'), '{ not json');
    expect(() => readInstalledRealtimePluginVersion(home)).not.toThrow();
    expect(readInstalledRealtimePluginVersion(home)).toBeNull();
  });

  it('prefers the newest generation when two project dirs exist (#501)', () => {
    const stale = writeInstalledPackage(home, '4.54.15', 'aaaa');
    writeInstalledPackage(home, '5.0.0', 'zzzz');
    writeInstalls(home, { installRecords: { 'shieldcortex-realtime': { version: '4.54.15', installPath: stale } } });
    expect(readInstalledRealtimePluginVersion(home)).toBe('5.0.0');
    expect(resolveRealtimePluginInstallPath(home)).toContain('zzzz');
  });
});

// ── EOVERRIDE drift detection (v4.33.0 auto-repair) ─────────────────────────

describe('findEoverrideRiskPins — the EOVERRIDE drift signature', () => {
  it('flags a package pinned in BOTH dependencies and overrides at DIFFERENT versions', () => {
    const risks = findEoverrideRiskPins({
      dependencies: { hono: '4.12.23', zod: '3.25.76' },
      overrides: { hono: '4.12.21', axios: '1.16.0' },
    });
    expect(risks).toEqual([{ name: 'hono', dependencyVersion: '4.12.23', overrideVersion: '4.12.21' }]);
  });

  it('does NOT flag a package present in both at the SAME version (npm accepts that)', () => {
    expect(findEoverrideRiskPins({ dependencies: { hono: '4.12.21' }, overrides: { hono: '4.12.21' } })).toEqual([]);
  });

  it('does NOT flag dependency-only or override-only packages', () => {
    expect(findEoverrideRiskPins({ dependencies: { zod: '3.25.76' }, overrides: { axios: '1.16.0' } })).toEqual([]);
  });

  it('ignores non-string override values (nested override objects are not the trap)', () => {
    expect(findEoverrideRiskPins({ dependencies: { hono: '4.12.23' }, overrides: { hono: { '.': '4.12.21' } } })).toEqual([]);
  });

  it('returns [] for empty / missing / non-object manifests', () => {
    expect(findEoverrideRiskPins({})).toEqual([]);
    expect(findEoverrideRiskPins(null)).toEqual([]);
    expect(findEoverrideRiskPins({ dependencies: {}, overrides: {} })).toEqual([]);
  });
});

// ── LATENT EOVERRIDE detection (v4.33.2) ────────────────────────────────────
//
// The v4.33.0 detector (findEoverrideRiskPins) only catches a CURRENT version
// mismatch. But the field failure on edith (2026-06-14) showed the mismatch is
// born DURING `openclaw plugins install`: OpenClaw refreshes the override from
// its bundled workspace (hono 4.12.18 → 4.12.21) while preserving the stale
// dependency pin (4.12.18) via `nextDependencies[x] = dependencies[x] ?? spec`.
// At REST the manifest looked clean (4.12.18 == 4.12.18), so repair stripped
// nothing and its own reinstall then threw EOVERRIDE. The durable signal is
// CO-PRESENCE (a managed-peer pin that is also an override), regardless of
// whether the versions currently match — those two values are maintained by
// independent mechanisms that WILL drift on the next override bump.

describe('findLatentEoverridePins — co-presence is the latent trap', () => {
  it('flags a package present in BOTH dependencies and overrides even when versions MATCH', () => {
    expect(findLatentEoverridePins({
      dependencies: { hono: '4.12.18', shieldcortex: '4.33.1' },
      overrides: { hono: '4.12.18', axios: '1.16.0' },
    })).toEqual(['hono']);
  });

  it('flags a co-present package that is currently mismatched too', () => {
    expect(findLatentEoverridePins({
      dependencies: { hono: '4.12.18' },
      overrides: { hono: '4.12.21' },
    })).toEqual(['hono']);
  });

  it('does NOT flag dependency-only (e.g. shieldcortex/zod) or override-only packages', () => {
    expect(findLatentEoverridePins({
      dependencies: { shieldcortex: '4.33.1', zod: '3.25.76' },
      overrides: { hono: '4.12.21', axios: '1.16.0' },
    })).toEqual([]);
  });

  it('ignores non-string override values', () => {
    expect(findLatentEoverridePins({ dependencies: { hono: '4.12.18' }, overrides: { hono: { '.': '4.12.18' } } })).toEqual([]);
  });

  it('returns [] for empty / missing / non-object manifests', () => {
    expect(findLatentEoverridePins({})).toEqual([]);
    expect(findLatentEoverridePins(null)).toEqual([]);
  });
});

describe('stripManagedPinsFromManifest — removes latent pins from deps AND managedPeerDependencies', () => {
  it('deletes the named pins from dependencies and from openclaw.managedPeerDependencies', () => {
    const manifest = {
      dependencies: { hono: '4.12.18', shieldcortex: '4.33.1', zod: '3.25.76' },
      overrides: { hono: '4.12.18' },
      openclaw: { managedPeerDependencies: ['ajv', 'express', 'hono', 'shieldcortex', 'zod'] },
    };
    const out = stripManagedPinsFromManifest(manifest, ['hono']);
    expect((out.dependencies as Record<string, unknown>).hono).toBeUndefined();
    expect((out.dependencies as Record<string, unknown>).shieldcortex).toBe('4.33.1'); // untouched
    expect((out.openclaw as { managedPeerDependencies: string[] }).managedPeerDependencies)
      .toEqual(['ajv', 'express', 'shieldcortex', 'zod']);
  });

  it('leaves overrides untouched (OpenClaw owns those; the override must govern)', () => {
    const out = stripManagedPinsFromManifest(
      { dependencies: { hono: '4.12.18' }, overrides: { hono: '4.12.18' }, openclaw: { managedPeerDependencies: ['hono'] } },
      ['hono'],
    );
    expect((out.overrides as Record<string, unknown>).hono).toBe('4.12.18');
  });

  it('is a no-op for names not present, and tolerates a missing openclaw block', () => {
    const out = stripManagedPinsFromManifest({ dependencies: { shieldcortex: '4.33.1' } }, ['hono']);
    expect((out.dependencies as Record<string, unknown>).shieldcortex).toBe('4.33.1');
  });
});

describe('realtime managed-project manifest + disabled-state helpers', () => {
  let home: string;
  beforeEach(() => { home = makeHome(); });
  afterEach(() => { fs.rmSync(home, { recursive: true, force: true }); });

  function projectRoot(hash = 'abc123'): string {
    return path.join(home, '.openclaw', 'npm', 'projects', `drakon-systems-shieldcortex-realtime-${hash}`);
  }
  function writeProjectManifest(manifest: unknown, hash = 'abc123'): string {
    const root = projectRoot(hash);
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify(manifest, null, 2));
    return root;
  }
  /**
   * The home decision's host reads, all naming `h` (r7; ignored before r7):
   * under Jest os.homedir() reads the runner's real env, not this suite's.
   */
  const agreeOn = (h: string) => ({ osHome: () => h, invokingHome: () => h, hasOpenClaw: (x: string) => fs.existsSync(path.join(x, '.openclaw')) });
  /** The policy in the default scope (HOME = `h`), whatever this process's env says (r5; before r5 there is no scope). */
  const policyOf = (h: string) => (typeof (pluginState as Record<string, unknown>).resolveManagedPinScope === 'function'
    ? readRealtimePluginPolicy(h, (resolveManagedPinScope as (...a: unknown[]) => ReturnType<typeof resolveManagedPinScope>)(h, { HOME: h }, agreeOn(h)))
    : (readRealtimePluginPolicy as (home: string) => ReturnType<typeof readRealtimePluginPolicy>)(h));
  function writeConfig(cfg: unknown): void {
    const dir = path.join(home, '.openclaw');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'openclaw.json'), JSON.stringify(cfg, null, 2));
  }

  it('resolveRealtimeProjectDir returns the project ROOT, not the nested package dir', () => {
    writeInstalledPackage(home, '4.32.8');          // <root>/node_modules/@drakon-systems/shieldcortex-realtime
    const root = writeProjectManifest({ dependencies: { hono: '4.12.23' }, overrides: { hono: '4.12.21' } });
    expect(resolveRealtimeProjectDir(home)).toBe(root);
  });

  // PR A r3 (Opus NIT-3): the nullable / boolean readers these tests once
  // covered had no production caller and were deleted; the same cases now
  // run through the tri-state readers doctor and repair use.
  it('readManagedManifestAt reads the managed manifest (deps + overrides)', () => {
    writeInstalledPackage(home, '4.32.8');
    writeProjectManifest({ dependencies: { hono: '4.12.23' }, overrides: { hono: '4.12.21' } });
    const r = readManagedManifestAt(resolveRealtimeProjectDir(home)!);
    expect(r.state).toBe('present');
    const m = r.state === 'present' ? r.manifest : null;
    expect(m?.dependencies).toEqual({ hono: '4.12.23' });
    expect(findEoverrideRiskPins(m)).toEqual([{ name: 'hono', dependencyVersion: '4.12.23', overrideVersion: '4.12.21' }]);
  });

  it('nothing installed: no project dir, and a project without package.json is absent (not unknown)', () => {
    expect(resolveRealtimeProjectDir(home)).toBeNull();
    const root = projectRoot();
    fs.mkdirSync(root, { recursive: true });
    expect(readManagedManifestAt(root).state).toBe('absent');
  });

  it('readManagedManifestAt: present-but-malformed pin maps are unknown; absent keys and nested overrides stay valid', () => {
    const root = projectRoot();
    const at = (m: unknown) => { writeProjectManifest(m); return readManagedManifestAt(root); };
    for (const bad of [
      { dependencies: false, overrides: { peer: '2.0.0' } },
      { dependencies: ['hono'] },
      { dependencies: { hono: 4 } },
      { overrides: 'hono@4' },
      { overrides: { hono: 4 } },
      { openclaw: 'x' },
      { openclaw: { managedPeerDependencies: 'hono' } },
      { openclaw: { managedPeerDependencies: [1] } },
    ]) {
      const r = at(bad);
      expect({ bad, state: r.state, kind: r.state === 'unknown' ? r.kind : null }).toEqual({ bad, state: 'unknown', kind: 'malformed' });
    }
    for (const ok of [{}, { name: 'x' }, { dependencies: {} }, { overrides: { hono: { '.': '4.12.21', zod: '3.0.0' } } }, { openclaw: {} }]) {
      expect({ ok, state: at(ok).state }).toEqual({ ok, state: 'present' });
    }
  });

  it('readManagedManifestAt: a link, a non-file, or a manifest resolving outside the project is not-plain', () => {
    const root = projectRoot();
    const other = writeProjectManifest({ dependencies: {} }, 'other');
    fs.mkdirSync(root, { recursive: true });
    fs.symlinkSync(path.join(other, 'package.json'), path.join(root, 'package.json'));
    const linked = readManagedManifestAt(root);
    expect(linked.state === 'unknown' ? linked.kind : linked.state).toBe('not-plain');
    fs.unlinkSync(path.join(root, 'package.json'));
    fs.mkdirSync(path.join(root, 'package.json'));
    const dir = readManagedManifestAt(root);
    expect(dir.state === 'unknown' ? dir.kind : dir.state).toBe('not-plain');
  });

  // PR A r4: one normalised policy snapshot (OpenClaw 2026.12.2 semantics:
  // ids trimmed, lowercased, matched exactly in allow / deny / entries).
  it('readRealtimePluginPolicy: excluded / entry-disabled / enabled / not-registered', () => {
    const cases: Array<[unknown, unknown]> = [
      [{}, { state: 'not-registered', why: 'no-entry' }],
      [{ plugins: { entries: {} } }, { state: 'not-registered', why: 'no-entry' }],
      [{ plugins: { entries: { 'shieldcortex-realtime': {} } } }, { state: 'not-registered', why: 'no-flag' }],
      [{ plugins: { entries: { 'shieldcortex-realtime': { enabled: true } } } }, { state: 'enabled', via: 'entry' }],
      [{ plugins: { entries: { ' ShieldCortex-Realtime ': { enabled: true } } } }, { state: 'enabled', via: 'entry' }],
      [{ plugins: { allow: ['shieldcortex-realtime'] } }, { state: 'enabled', via: 'allow' }],
      [{ plugins: { allow: ['  SHIELDCORTEX-REALTIME'] } }, { state: 'enabled', via: 'allow' }],
      [{ plugins: { entries: { 'shieldcortex-realtime': { enabled: false } } } }, { state: 'entry-disabled' }],
      // Later keys for the same normalised id override earlier ones, as in OpenClaw.
      [{ plugins: { entries: { 'shieldcortex-realtime': { enabled: true }, 'SHIELDCORTEX-REALTIME': { enabled: false } } } }, { state: 'entry-disabled' }],
      [{ plugins: { enabled: false, entries: { 'shieldcortex-realtime': { enabled: true } } } }, { state: 'excluded', by: 'all-plugins' }],
      [{ plugins: { deny: ['shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { enabled: true } } } }, { state: 'excluded', by: 'denied' }],
      [{ plugins: { deny: [' SHIELDCORTEX-REALTIME '] } }, { state: 'excluded', by: 'denied' }],
      [{ plugins: { allow: ['other'], entries: { 'shieldcortex-realtime': { enabled: true } } } }, { state: 'excluded', by: 'not-allowed' }],
      // Exact match only: no suffix / path matching.
      [{ plugins: { deny: ['npm/shieldcortex-realtime'] } }, { state: 'not-registered', why: 'no-entry' }],
      [{ plugins: { allow: ['npm/shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { enabled: true } } } }, { state: 'excluded', by: 'not-allowed' }],
      // PR A r5 (Sol B1, Opus BLOCKER-1): exclusion dominates the entry flag —
      // an entry `enabled: false` never masks an allow-list, deny or global
      // exclusion (OpenClaw's install edits allow/deny whatever the entry says).
      [{ plugins: { allow: ['other'], entries: { 'shieldcortex-realtime': { enabled: false } } } }, { state: 'excluded', by: 'not-allowed' }],
      [{ plugins: { deny: ['shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { enabled: false } } } }, { state: 'excluded', by: 'denied' }],
      [{ plugins: { enabled: false, entries: { 'shieldcortex-realtime': { enabled: false } } } }, { state: 'excluded', by: 'all-plugins' }],
      // An allow list that names it, with the entry disabled: the re-enable case.
      [{ plugins: { allow: ['shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { enabled: false } } } }, { state: 'entry-disabled' }],
    ];
    for (const [cfg, want] of cases) {
      writeConfig(cfg);
      expect({ cfg, got: policyOf(home) }).toEqual({ cfg, got: want });
    }
    fs.rmSync(path.join(home, '.openclaw', 'openclaw.json'));
    expect(policyOf(home)).toEqual({ state: 'not-registered', why: 'no-config' });
  });

  it('readRealtimePluginPolicy: what cannot be read or interpreted is unknown, never an answer', () => {
    const dir = path.join(home, '.openclaw');
    fs.mkdirSync(dir, { recursive: true });
    // PR A r5 (Sol SF3): a parse failure is "could not parse" — JSON5 OR a
    // syntax error, never claimed to be valid JSON5 — and an include is "not
    // resolved"; both say the plugin POLICY was not verified. No rewrite advice.
    const parsed = /^~\/\.openclaw\/openclaw\.json could not be parsed as strict JSON \(it may use JSON5 syntax, which OpenClaw also reads, or it may have a syntax error\), so the plugin policy was not verified$/;
    const included = /^~\/\.openclaw\/openclaw\.json uses `\$include` where this plugin's policy or load paths are set, and this check does not resolve includes, so the plugin policy was not verified\. Nothing is wrong with the config because of this$/;
    const substituted = /uses a `\$\{…\}` substitution in this plugin's policy or load paths, and this check does not resolve substitutions, so the plugin policy was not verified/;
    const cases: Array<[string, string, RegExp]> = [
      ['{ plugins: { entries: {} } }', 'parse', parsed],
      ['{"plugins": {"entries": ', 'parse', parsed],
      ['[]', 'unreadable', /is not a JSON object, so the plugin policy was not verified$/],
      [JSON.stringify({ $include: './more.json' }), 'include', included],
      [JSON.stringify({ plugins: { $include: './p.json' } }), 'include', included],
      [JSON.stringify({ plugins: { load: { $include: './paths.json' } } }), 'include', included],
      [JSON.stringify({ plugins: { load: { paths: [{ $include: './one.json' }] } } }), 'include', included],
      [JSON.stringify({ plugins: { allow: [{ $include: './allow.json' }] } }), 'include', included],
      [JSON.stringify({ plugins: { deny: [{ $include: './deny.json' }] } }), 'include', included],
      [JSON.stringify({ plugins: { entries: { $include: './entries.json' } } }), 'include', included],
      [JSON.stringify({ plugins: { entries: { ' ShieldCortex-Realtime ': { $include: './rt.json' } } } }), 'include', included],
      // PR A r6 (Opus NIT-3): an include in the realtime entry's own `config`
      // no longer counts (see the controls below); elsewhere in the entry it does.
      [JSON.stringify({ plugins: { entries: { 'shieldcortex-realtime': { enabled: { $include: './flag.json' } } } } }), 'include', included],
      [JSON.stringify({ plugins: { installs: { 'shieldcortex-realtime': { $include: './rec.json' } } } }), 'include', included],
      [JSON.stringify({ plugins: { allow: ['${PLUGIN}'] } }), 'substitution', substituted],
      [JSON.stringify({ plugins: { deny: ['${DENY}'] } }), 'substitution', substituted],
      [JSON.stringify({ plugins: { load: { paths: ['${HOME}/plugins'] } } }), 'substitution', substituted],
      [JSON.stringify({ plugins: { entries: { '${ID}': { enabled: true } } } }), 'substitution', substituted],
      [JSON.stringify({ plugins: { installs: { 'shieldcortex-realtime': { installPath: '${ROOT}/x' } } } }), 'substitution', substituted],
      [JSON.stringify({ plugins: 'off' }), 'shape', /cannot interpret/],
      [JSON.stringify({ plugins: { enabled: 'false' } }), 'shape', /cannot interpret/],
      [JSON.stringify({ plugins: { allow: 'shieldcortex-realtime' } }), 'shape', /cannot interpret/],
      [JSON.stringify({ plugins: { entries: { 'shieldcortex-realtime': { enabled: 0 } } } }), 'shape', /cannot interpret/],
    ];
    for (const [raw, cause, text] of cases) {
      fs.writeFileSync(path.join(dir, 'openclaw.json'), raw);
      const p = policyOf(home);
      expect({ raw, state: p.state, cause: p.state === 'unknown' ? p.cause : null }).toEqual({ raw, state: 'unknown', cause });
      expect(p.state === 'unknown' ? p.text : '').toMatch(text);
      expect(p.state === 'unknown' ? p.text : '').not.toMatch(/rewrit|flatten|is JSON5|valid JSON5|plugin pins were not verified/i);
    }
    // PR A r5 (Sol SF2, Opus NIT-1): an include or substitution where it
    // cannot change THIS plugin's policy or selection is not a doubt —
    // outside `plugins`, or inside ANOTHER plugin's own entry, or in the
    // realtime entry's own `config` values (secrets), not its flag.
    for (const cfg of [
      { agents: { $include: './agents.json' }, plugins: { allow: ['shieldcortex-realtime'] } },
      { plugins: { allow: ['shieldcortex-realtime'], entries: { other: { config: { $include: './x.json' } } } } },
      { plugins: { allow: ['shieldcortex-realtime'], entries: { other: { $include: './other.json' } } } },
      { plugins: { allow: ['shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { config: { apiKey: '${SC_KEY}' } } } } },
      // PR A r6 (Opus NIT-3): an include nested in the realtime entry's own
      // `config` merges into that object only; it cannot change `enabled`.
      { plugins: { allow: ['shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { config: { $include: './rt.json' } } } } },
      { plugins: { allow: ['shieldcortex-realtime'], entries: { 'shieldcortex-realtime': { config: { nested: { $include: './rt.json' } } } } } },
      { agents: { list: ['${AGENT}'] }, plugins: { allow: ['shieldcortex-realtime'] } },
    ]) {
      fs.writeFileSync(path.join(dir, 'openclaw.json'), JSON.stringify(cfg));
      expect({ cfg, got: policyOf(home) }).toEqual({ cfg, got: { state: 'enabled', via: 'allow' } });
    }
  });

  // PR A r6 (envelope a): the managed-pin check certifies only OpenClaw's
  // DEFAULT scope, from the environment this command runs in — a home, state
  // folder, profile or config other than the default is unknown, never followed.
  it('resolveManagedPinScope: the default scope only — any override that does not resolve to the default is unknown', () => {
    const stateDir = path.join(home, '.openclaw');
    const def = { state: 'ok', home, configPath: path.join(stateDir, 'openclaw.json') };
    const unknown = (re: RegExp) => expect.objectContaining({
      state: 'unknown',
      text: expect.stringMatching(new RegExp(`${re.source}; this check reads only OpenClaw's default home, ~/\\.openclaw and ~/\\.openclaw/openclaw\\.json, so the plugin pins and policy were not checked$`)),
    });
    const H = { HOME: home };
    const cases: Array<[NodeJS.ProcessEnv, unknown]> = [
      [H, def],
      [{ USERPROFILE: home }, def],
      [{ ...H, OPENCLAW_CONFIG_PATH: '  ', OPENCLAW_STATE_DIR: '', OPENCLAW_PROFILE: ' ', OPENCLAW_HOME: ' ' }, def],
      [{ ...H, OPENCLAW_HOME: home }, def],
      [{ ...H, OPENCLAW_HOME: '~' }, def],
      [{ ...H, OPENCLAW_HOME: path.join(home, 'alt') }, unknown(/^OPENCLAW_HOME points OpenClaw at a home other than the one it uses by default/)],
      [{ ...H, OPENCLAW_HOME: 'alt' }, unknown(/^OPENCLAW_HOME is a relative path, which OpenClaw resolves against its own working directory/)],
      // r7: a HOME that is not the OS home / invoking home, with OpenClaw under one of them.
      [{ HOME: path.join(home, 'other') }, unknown(/^this command and OpenClaw may use different homes \(HOME, the OS home and the invoking user's home are not all the same folder, as under sudo\)/)],
      [{ ...H, OPENCLAW_CONFIG_PATH: ' ~/.openclaw/openclaw.json ' }, def],
      [{ ...H, OPENCLAW_CONFIG_PATH: path.join(stateDir, 'openclaw.json') }, def],
      [{ ...H, OPENCLAW_CONFIG_PATH: '~/alt/oc.json' }, unknown(/^OPENCLAW_CONFIG_PATH names a config other than ~\/\.openclaw\/openclaw\.json/)],
      [{ ...H, OPENCLAW_CONFIG_PATH: '/etc/openclaw/oc.json' }, unknown(/^OPENCLAW_CONFIG_PATH names a config other than ~\/\.openclaw\/openclaw\.json/)],
      [{ ...H, OPENCLAW_CONFIG_PATH: 'alt/oc.json' }, unknown(/^OPENCLAW_CONFIG_PATH is a relative path, which OpenClaw resolves against its own working directory/)],
      [{ ...H, OPENCLAW_STATE_DIR: stateDir }, def],
      [{ ...H, OPENCLAW_STATE_DIR: '~/.openclaw' }, def],
      [{ ...H, OPENCLAW_STATE_DIR: '/var/lib/openclaw' }, unknown(/^OPENCLAW_STATE_DIR moves OpenClaw's state outside ~\/\.openclaw/)],
      [{ ...H, OPENCLAW_STATE_DIR: 'state' }, unknown(/^OPENCLAW_STATE_DIR is a relative path, which OpenClaw resolves against its own working directory/)],
      [{ ...H, OPENCLAW_PROFILE: 'work' }, unknown(/^OPENCLAW_PROFILE selects a profile whose state is outside ~\/\.openclaw/)],
      [{ ...H, OPENCLAW_PROFILE: ' Default ' }, def],
      // Stricter than OpenClaw (whose explicit state dir wins): any named profile is unknown.
      [{ ...H, OPENCLAW_STATE_DIR: stateDir, OPENCLAW_PROFILE: 'work' }, unknown(/^OPENCLAW_PROFILE selects a profile whose state is outside ~\/\.openclaw/)],
    ];
    const scopeOf = resolveManagedPinScope as (...a: unknown[]) => ReturnType<typeof resolveManagedPinScope>;
    const P = { osHome: () => home, invokingHome: () => home, hasOpenClaw: () => true };
    for (const [env, want] of cases) {
      expect({ env, got: scopeOf(home, env, P) }).toEqual({ env, got: want });
    }

    // An alternate config is never read: the default file decides, or unknown.
    writeConfig({ plugins: { deny: ['shieldcortex-realtime'] } });
    const alt = path.join(home, 'alt', 'oc.json');
    fs.mkdirSync(path.dirname(alt), { recursive: true });
    fs.writeFileSync(alt, JSON.stringify({ plugins: { entries: { 'shieldcortex-realtime': { enabled: true } } } }));
    expect(readRealtimePluginPolicy(home, scopeOf(home, { ...H, OPENCLAW_CONFIG_PATH: '~/alt/oc.json' }, P))).toEqual(
      expect.objectContaining({ state: 'unknown', cause: 'scope' }),
    );
    expect(policyOf(home)).toEqual({ state: 'excluded', by: 'denied' });
    expect(readRealtimePluginPolicy(home, scopeOf(home, { ...H, OPENCLAW_STATE_DIR: '/var/lib/openclaw' }, P))).toEqual(
      expect.objectContaining({ state: 'unknown', cause: 'scope' }),
    );
  });

  // PR A r7 (Sol B1): OPENCLAW_CONFIG_PATH is compared as a LITERAL path. With
  // no state folder set, OpenClaw takes its npm and extensions folders from
  // the folder that path is in, so an alias elsewhere that links to the
  // default file is unknown; a literal spelling of the default is not.
  it('resolveManagedPinScope: an OPENCLAW_CONFIG_PATH alias in another folder, linked to the default file, is unknown (cause override)', () => {
    writeConfig({ plugins: { allow: ['shieldcortex-realtime'] } });
    const alias = path.join(home, 'config-alias', 'openclaw.json');
    fs.mkdirSync(path.dirname(alias), { recursive: true });
    fs.symlinkSync(path.join(home, '.openclaw', 'openclaw.json'), alias);
    const scopeOf = resolveManagedPinScope as (...a: unknown[]) => ReturnType<typeof resolveManagedPinScope>;
    const P = agreeOn(home);
    expect(scopeOf(home, { HOME: home, OPENCLAW_CONFIG_PATH: alias }, P)).toEqual({
      state: 'unknown',
      cause: 'override',
      text: 'OPENCLAW_CONFIG_PATH names ~/.openclaw/openclaw.json through another path, and OpenClaw takes its plugin folders from the folder that path is in; this check reads only OpenClaw\'s default home, ~/.openclaw and ~/.openclaw/openclaw.json, so the plugin pins and policy were not checked',
    });
    // A folder link in the middle of the path counts the same way.
    const dirAlias = path.join(home, 'oc-alias');
    fs.symlinkSync(path.join(home, '.openclaw'), dirAlias);
    expect(scopeOf(home, { HOME: home, OPENCLAW_CONFIG_PATH: path.join(dirAlias, 'openclaw.json') }, P)).toEqual(expect.objectContaining({ state: 'unknown', cause: 'override' }));
    // Controls: the literal default, with or without `~`.
    expect(scopeOf(home, { HOME: home, OPENCLAW_CONFIG_PATH: path.join(home, '.openclaw', 'openclaw.json') }, P)).toEqual(expect.objectContaining({ state: 'ok' }));
    expect(scopeOf(home, { HOME: home, OPENCLAW_CONFIG_PATH: '~/.openclaw/openclaw.json' }, P)).toEqual(expect.objectContaining({ state: 'ok' }));
  });

  // PR A r7 (Sol SF1, Opus SHOULD-FIX-1 / NIT-1): ONE home decision. Homes
  // that disagree with no OpenClaw under any of them are "not detected"
  // (absent) — main's skip; with OpenClaw under one of them, unknown (cause
  // home) for doctor's home and the repair's alike. An explicit non-default
  // override stays cause override whatever the homes say.
  it('resolveManagedPinScope: homes that disagree — absent with no OpenClaw anywhere, unknown (cause home) with OpenClaw under one; doctor and repair agree', () => {
    const scopeOf = resolveManagedPinScope as (...a: unknown[]) => ReturnType<typeof resolveManagedPinScope>;
    const other = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-r7-other-'));
    try {
      const has = new Set<string>();
      const probe = (osHome: string, invoking: string) => ({ osHome: () => osHome, invokingHome: () => invoking, hasOpenClaw: (h: string) => has.has(h) });
      const homeText = expect.stringMatching(/^this command and OpenClaw may use different homes/);

      // Windows-shaped: HOME is not USERPROFILE (the OS home); doctor passes the OS home.
      const win = { HOME: other, USERPROFILE: home };
      expect(scopeOf(home, win, probe(home, home))).toEqual({ state: 'absent' });
      has.add(other);
      expect(scopeOf(home, win, probe(home, home))).toEqual({ state: 'unknown', cause: 'home', text: homeText });
      has.clear();

      // sudo-shaped: HOME and the OS home are root's (`home`), the invoking user's is `other`.
      const sudo = { HOME: home };
      const p = probe(home, other);
      expect([scopeOf(home, sudo, p), scopeOf(other, sudo, p)]).toEqual([{ state: 'absent' }, { state: 'absent' }]);
      has.add(other); // OpenClaw only under the invoking user
      expect([scopeOf(home, sudo, p), scopeOf(other, sudo, p)]).toEqual([
        { state: 'unknown', cause: 'home', text: homeText },
        { state: 'unknown', cause: 'home', text: homeText },
      ]);
      has.clear();

      // An explicit non-default override is `override`, also with no OpenClaw anywhere.
      expect(scopeOf(home, { ...sudo, OPENCLAW_STATE_DIR: '/var/lib/openclaw' }, p)).toEqual(expect.objectContaining({ state: 'unknown', cause: 'override' }));
      // Control: every candidate the same folder.
      expect(scopeOf(home, sudo, probe(home, home))).toEqual({ state: 'ok', home, configPath: path.join(home, '.openclaw', 'openclaw.json') });
    } finally {
      fs.rmSync(other, { recursive: true, force: true });
    }
  });
});
