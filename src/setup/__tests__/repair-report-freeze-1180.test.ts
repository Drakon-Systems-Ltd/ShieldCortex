/**
 * #1180 final round: the four reporting defects named when the PR was frozen
 * at 14b34b63, plus CASE's two standing findings at that head. Report layer
 * only — what `summariseRepair`, the full/compact repair report, the update
 * ledger and the update closing screen say. Nothing here plans, executes or
 * changes an exit code.
 *
 * 1. A consented live enforcement probe that did not confirm the plugin is
 *    stated in the headline and the ledger whatever else is reported — a
 *    restart owed, changes not loaded, a restart not confirmed back up, or a
 *    version finding — and is never followed by "not known-broken".
 * 2. A version is reported only when the evidence identifies the selected
 *    copy; otherwise it is unknown (and the update screen says so, never
 *    "behind").
 * 3. Version, source and selected copy come from one observation: the
 *    self-check reader's own reading of the selected copy. Another copy (a
 *    disk-scan build, the version this run's update step installed) never
 *    stands in for it, and never decides the outcome class.
 * 4. Neither an unrelated older copy nor an unread selected version proves
 *    the gateway unprotected.
 *
 * Pure: synthetic verdicts through the real pure functions. `child_process`
 * is tripwired and the host environment scrubbed and restored.
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import type { ReconcileExecResult, StepResult } from '../openclaw-reconcile.js';
import type { CanaryResult, SelfCheckVerdict } from '../openclaw-selfcheck.js';
import type { ReconcileVerdict } from '../../integrations/openclaw-plugin-index.js';
import type { RepairVerdictInput } from '../repair-verdict.js';
import { expectNoLaunch, installLaunchTripwire, isolateHostEnv } from '../../__tests__/support/openclaw-host-isolation.js';

const tripwire = installLaunchTripwire();

const { formatReconcileReport, protectionLedgerFromReconcile } = await import('../openclaw-reconcile.js');
const { evaluateSelfCheck } = await import('../openclaw-selfcheck.js');
const { reconcilePluginState, planReconcileActions } = await import('../../integrations/openclaw-plugin-index.js');
const { summariseRepair, renderRepairHeadline } = await import('../repair-verdict.js');
const { buildUpdateSummary } = await import('../../cli/update-summary.js');
const { gatewayRestartCommand } = await import('../gateway-restart-command.js');

const PLUGIN = 'shieldcortex-realtime';
const PKG = '@drakon-systems/shieldcortex-realtime';
const CLI = '5.22.1';
const PROBE = /live enforcement probe did not confirm (?:the plugin|it)/;
const NOT_KNOWN_BROKEN = /not known-broken/;
const DOWNGRADE = /behind|older|downgrade/i;
const INSTALL = /plugins install|npm i -g|--force/;
// The restart command is platform-specific (systemctl on linux, launchctl on
// darwin); the report must carry the one this host's operator would run.
const RESTART_CMD = gatewayRestartCommand().command ?? 'shieldcortex doctor';

let home: string;
let restoreEnv: () => void;
let ttyDescriptor: PropertyDescriptor | undefined;

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-1180-freeze-'));
  restoreEnv = isolateHostEnv(home);
  tripwire.reset();
  // Consent comes only from SHIELDCORTEX_ALLOW_GATEWAY_CANARY (scrubbed above)
  // or a TTY stdin: pin the TTY off, so a row is consented only when it says so.
  ttyDescriptor = Object.getOwnPropertyDescriptor(process.stdin, 'isTTY');
  Object.defineProperty(process.stdin, 'isTTY', { value: undefined, configurable: true, writable: true });
});

afterEach(() => {
  try {
    expectNoLaunch(tripwire);
  } finally {
    if (ttyDescriptor) Object.defineProperty(process.stdin, 'isTTY', ttyDescriptor);
    else delete (process.stdin as { isTTY?: boolean }).isTTY;
    restoreEnv();
    fs.rmSync(home, { recursive: true, force: true });
  }
});

const consentCanary = (): void => {
  process.env.SHIELDCORTEX_ALLOW_GATEWAY_CANARY = '1';
};
const NO_CANARY: CanaryResult = { ran: false, denied: false, auditEntryFound: false, detail: 'live canary needs consent' };
const FAILED_PROBE: CanaryResult = { ran: true, denied: false, auditEntryFound: false };
const LIVE_PROBE: CanaryResult = { ran: true, denied: true, auditEntryFound: true };

/** A post-state that read no selected build; `onDiskVersion` is the disk scan's (another copy). */
const postState = (onDiskVersion: string | null): ReconcileVerdict => reconcilePluginState({
  pluginId: PLUGIN,
  expectedVersion: CLI,
  config: { enabled: null, inAllow: false },
  installsJson: null,
  index: null,
  indexUnreadable: true,
  onDiskVersion,
  liveRoster: null,
});

/** The self-check over a given selected-copy reading, roster and probe. */
const check = (over: Partial<Parameters<typeof evaluateSelfCheck>[0]> = {}): SelfCheckVerdict => evaluateSelfCheck({
  pluginId: PLUGIN,
  index: null,
  liveRoster: [PLUGIN],
  canary: NO_CANARY,
  expectedVersion: CLI,
  onDiskVersion: null,
  ...over,
});

/** An applied run shaped as the executor records it, with any restart steps before the self-check. */
const applied = (post: ReconcileVerdict, sc: SelfCheckVerdict, canary: CanaryResult, steps: StepResult[] = [], selfCheckStep: Partial<StepResult> = {}): ReconcileExecResult => {
  const why = sc.reasons.join('; ');
  return {
    verdict: post,
    postVerdict: post,
    plan: planReconcileActions(post, { pluginId: PLUGIN, packageName: PKG, expectedVersion: CLI }),
    applied: true,
    stepResults: [...steps, { kind: 'self-check', ok: false, detail: why, ...selfCheckStep }],
    selfCheck: { ...sc, index: null, liveRoster: null, canary },
    ok: false,
    messages: [`self-check FAILED after remediation — plugin not confirmed loaded + enforcing: ${why}`],
  };
};
const head = (lines: string[]): string => lines.slice(0, 2).join('\n');

// ── 1. A failed pre-change probe is never masked by a restart warning ──────

/** The restart situations the report can be in, as `summariseRepair` input and as executor steps. */
const RESTARTS = [
  {
    name: 'restart owed (pending)',
    input: { restartPending: true, restartCommand: RESTART_CMD },
    steps: [{ kind: 'gateway-reload', ok: true, detail: 'restarted earlier this run', restart: 'pending' }] as StepResult[],
    selfCheckStep: {},
    restartText: /not loaded yet: the gateway was restarted before them/,
    next: RESTART_CMD,
  },
  {
    name: 'restart owed, the run\'s restart not confirmed back up',
    input: { restartPending: true, readinessUnproven: true },
    steps: [{ kind: 'gateway-reload', ok: true, detail: 'readiness timed out', restart: 'timed-out', changesUnloaded: true }] as StepResult[],
    selfCheckStep: {},
    restartText: /not loaded yet, and the gateway restart was not confirmed back up/,
    next: 'shieldcortex doctor',
  },
  {
    name: 'changes not loaded: restart failed',
    input: { changesNotLoaded: 'failed', restartCommand: RESTART_CMD },
    steps: [{ kind: 'gateway-reload', ok: false, detail: 'restart failed', restart: 'failed' }] as StepResult[],
    selfCheckStep: { preChangeEvidence: true },
    restartText: /not loaded: the gateway restart after them failed/,
    next: RESTART_CMD,
  },
  {
    name: 'changes not loaded: restart skipped',
    input: { changesNotLoaded: 'skipped', restartCommand: RESTART_CMD },
    steps: [{ kind: 'gateway-reload', ok: false, detail: 'restart skipped', restart: 'skipped' }] as StepResult[],
    selfCheckStep: { preChangeEvidence: true },
    restartText: /not loaded: the gateway was not restarted after them/,
    next: RESTART_CMD,
  },
  {
    name: 'changes not loaded: restart unconfirmed',
    input: { changesNotLoaded: 'unconfirmed', readinessUnproven: true },
    steps: [{ kind: 'gateway-reload', ok: true, detail: 'readiness could not be observed', restart: 'unconfirmed' }] as StepResult[],
    selfCheckStep: { preChangeEvidence: true },
    restartText: /not confirmed loaded: the gateway restart after them was not confirmed back up/,
    next: 'shieldcortex doctor',
  },
] as const;

/** The selected-copy readings the self-check can report, as `evaluateSelfCheck` input. */
const UNMEASURED = [
  { name: 'version unread', over: { onDiskReason: 'the selected folder holds no build' } },
  { name: 'known wrong source', over: { onDiskWrongSource: true, onDiskMeasuredVersion: CLI, onDiskReason: `the copy OpenClaw selected (v${CLI}) was installed from clawhub, not npm` } },
  { name: 'provenance unverified', over: { onDiskProvenanceUnverified: true, onDiskMeasuredVersion: CLI, onDiskReason: 'a record for a different folder names clawhub' } },
] as const;

describe('#1180 (1): a failed consented probe is stated beside every restart warning, in the headline and the ledger', () => {
  for (const r of RESTARTS) {
    for (const u of [...UNMEASURED, { name: 'version current', over: { onDiskVersion: CLI } }, { name: 'version measured older (Sol F3)', over: { onDiskVersion: '5.20.0' } }]) {
      it(`${r.name} × ${u.name}: full, compact and ledger state the probe AND the restart; never "not known-broken"`, () => {
        consentCanary();
        const sc = check({ canary: FAILED_PROBE, ...u.over });
        expect(sc).toMatchObject({ rosterState: 'loaded', canaryProof: false });
        const result = applied(postState(null), sc, FAILED_PROBE, [...r.steps], r.selfCheckStep);
        const full = formatReconcileReport(result);
        const compact = formatReconcileReport(result, { compact: true });
        const ledger = protectionLedgerFromReconcile(result);
        expect(ledger.outcome).toBe('unknown');
        for (const text of [head(full), head(compact), ledger.detail.join('\n')]) {
          expect(text).toMatch(PROBE);
          expect(text).toMatch(r.restartText);
          expect(text).not.toMatch(NOT_KNOWN_BROKEN);
          expect(text).not.toMatch(INSTALL);
        }
        // The restart case's own next step is kept unchanged (#977: never a
        // restart into a window where one may still be starting).
        expect(ledger.facts.nextCommand).toBe(r.next);
      });
    }
  }

  it('CASE @14b34b63 exact inputs: loaded, consented, probe false, version unread + restartPending / changesNotLoaded:failed', () => {
    const sc: RepairVerdictInput['selfCheck'] = { ok: false, rosterState: 'loaded', canaryProof: false, versionProof: false, versionUnread: true };
    for (const extra of [{ restartPending: true }, { changesNotLoaded: 'failed' as const }]) {
      const v = summariseRepair({ applied: true, canaryConsented: true, expectedVersion: '5.40.0', selfCheck: sc, ...extra });
      expect(v.outcome).toBe('unknown');
      expect(v.headline).toMatch(PROBE);
      expect(v.headline).toMatch(/Restart the gateway/);
      expect(v.headline).not.toMatch(NOT_KNOWN_BROKEN);
    }
  });

  it('exhaustive: every applied input with a consented probe that did not confirm (roster not absent) states the probe, never "not known-broken", never a protected class', () => {
    const versions = [
      { versionProof: true },
      { versionProof: false },
      { versionProof: false, selectedCopyVersion: '5.20.0' },
      { versionProof: false, selectedCopyVersion: '4.0.0' },
      { versionProof: false, versionUnread: true },
      { versionProof: false, versionWrongSource: true, selectedCopyVersion: CLI },
      { versionProof: false, versionWrongSource: true, selectedCopyVersion: '5.20.0' },
      { versionProof: false, versionProvenanceUnverified: true, selectedCopyVersion: CLI },
      { versionProof: false, versionProvenanceUnverified: true, selectedCopyVersion: '4.0.0' },
    ] as const;
    const restarts: Array<Partial<RepairVerdictInput>> = [
      {},
      { readinessUnproven: true },
      { restartPending: true },
      { restartPending: true, restartCommand: RESTART_CMD },
      { restartPending: true, readinessUnproven: true },
      { changesNotLoaded: 'failed', restartCommand: RESTART_CMD },
      { changesNotLoaded: 'skipped', restartCommand: RESTART_CMD },
      { changesNotLoaded: 'unconfirmed', readinessUnproven: true },
    ];
    let rows = 0;
    for (const flags of versions) {
      for (const rosterState of ['loaded', 'unproven'] as const) {
        for (const restart of restarts) {
          for (const onDiskVersion of [null, '4.0.0', '5.20.0', CLI]) {
            for (const selectedBuild of [null, '4.0.0', '5.20.0', CLI]) {
              const v = summariseRepair({
                applied: true, canaryConsented: true, expectedVersion: CLI, onDiskVersion, ...restart,
                ...(selectedBuild ? { installedVersion: selectedBuild, installedVersionSource: 'selected-build' as const } : {}),
                selfCheck: { ok: false, rosterState, canaryProof: false, ...flags },
              });
              const text = renderRepairHeadline(v).join('\n');
              expect(text).toMatch(PROBE);
              expect(text).not.toMatch(NOT_KNOWN_BROKEN);
              expect(['unknown', 'unprotected']).toContain(v.outcome);
              rows += 1;
            }
          }
        }
      }
    }
    expect(rows).toBe(9 * 2 * 8 * 4 * 4);
  });

  it('control: the same restart cases with the probe passing or not consented say nothing about a failed probe', () => {
    for (const restart of [{ restartPending: true }, { changesNotLoaded: 'failed' as const }, { readinessUnproven: true }]) {
      for (const [canaryConsented, canaryProof] of [[true, true], [false, false]] as const) {
        const v = summariseRepair({
          applied: true, canaryConsented, expectedVersion: CLI, ...restart,
          selfCheck: { ok: false, rosterState: 'loaded', canaryProof, versionProof: true },
        });
        expect(v.headline).not.toMatch(PROBE);
      }
    }
  });
});

// ── 2 + 4. An unrelated copy or an unread selected version never convicts ─

describe('#1180 (2, 4): with no reading of the selected copy, no version is reported, nothing is "behind", nothing is unprotected', () => {
  it('CASE @14b34b63 B2: loaded, probe proved enforcement live, version unread, an older 5.39.0 copy elsewhere: not ❌, not unprotected, the other copy not named', () => {
    const v = summariseRepair({
      applied: true, canaryConsented: true, expectedVersion: '5.40.0', onDiskVersion: '5.39.0',
      selfCheck: { ok: false, rosterState: 'loaded', canaryProof: true, versionProof: false, versionUnread: true },
    });
    expect(v.outcome).not.toBe('unprotected');
    expect(['unknown', 'protected-unproven']).toContain(v.outcome);
    const text = renderRepairHeadline(v).join('\n');
    expect(text).not.toMatch(/❌/);
    expect(text).not.toMatch(/5\.39\.0/);
    expect(text).not.toMatch(DOWNGRADE);
    expect(text).not.toMatch(INSTALL);
  });

  it('exhaustive (pure): unread / wrong-source / provenance-unverified with no selected reading, any other copy, any roster or probe: never unprotected, the other copy never named', () => {
    for (const flags of [{ versionUnread: true }, { versionWrongSource: true }, { versionProvenanceUnverified: true }] as const) {
      for (const rosterState of ['loaded', 'unproven'] as const) {
        for (const onDiskVersion of ['4.0.0', '5.20.0', '5.21.9']) {
          for (const [canaryConsented, canaryProof] of [[true, true], [true, false], [false, false]] as const) {
            const v = summariseRepair({
              applied: true, canaryConsented, expectedVersion: CLI, onDiskVersion,
              selfCheck: { ok: false, rosterState, canaryProof, versionProof: false, ...flags },
            });
            const text = renderRepairHeadline(v).join('\n');
            expect(v.outcome).not.toBe('unprotected');
            expect(text).not.toMatch(/❌/);
            expect(text).not.toContain(onDiskVersion);
            expect(text).not.toMatch(DOWNGRADE);
            expect(text).not.toMatch(INSTALL);
          }
        }
      }
    }
  });

  it.each(UNMEASURED)('the update ledger and closing screen, $name with an older copy elsewhere: no version, versionOk not false, the screen says the version is unconfirmed, never "behind"', ({ over }) => {
    const sc = check({ ...over, liveRoster: [PLUGIN] });
    expect(sc.versionProof).toBe(false);
    const ledger = protectionLedgerFromReconcile(applied(postState('5.20.0'), sc, NO_CANARY));
    expect(ledger.outcome).not.toBe('unprotected');
    expect(ledger.status).not.toBe('failed');
    expect(ledger.facts.versionOk).not.toBe(false);
    expect(ledger.facts.pluginVersion).not.toBe('5.20.0');
    expect(ledger.facts.versionUnconfirmed).toBe(true);
    expect(ledger.detail.join('\n')).not.toMatch(/5\.20\.0/);
    const summary = buildUpdateSummary({
      fromVersion: '5.21.0', toVersion: CLI, packageState: 'updated', engine: { ok: true },
      plugin: { status: 'ok' }, skill: { status: 'ok' }, hook: { status: 'ok' }, hermes: { status: 'skip' }, guardOn: false,
      protection: { status: ledger.status, ...ledger.facts },
    });
    const row = summary.rows.find((r) => r.label === 'OpenClaw');
    expect(row).toBeDefined();
    expect(row!.text).not.toMatch(/behind/);
    expect(row!.text).not.toMatch(/5\.20\.0/);
    expect(row!.text).toMatch(/version unconfirmed/);
    expect(row!.mark).toBe('check');
    expect(row!.command).toBe(ledger.facts.nextCommand);
  });

  it('Sol F2: roster proves loaded, selected v5.20.0 older than CLI: the update screen shows the version problem, never "started without the plugin"', () => {
    const sc = check({ onDiskVersion: '5.20.0', canary: LIVE_PROBE });
    expect(sc.rosterState).toBe('loaded');
    const ledger = protectionLedgerFromReconcile(applied(postState('4.0.0'), sc, LIVE_PROBE));
    expect(ledger).toMatchObject({ status: 'failed' });
    expect(ledger.facts.loaded).toBe('yes');
    const summary = buildUpdateSummary({
      fromVersion: '5.21.0', toVersion: CLI, packageState: 'updated', engine: { ok: true },
      plugin: { status: 'ok' }, skill: { status: 'ok' }, hook: { status: 'ok' }, hermes: { status: 'skip' }, guardOn: true,
      protection: { status: ledger.status, ...ledger.facts },
    });
    const row = summary.rows.find((r) => r.label === 'OpenClaw')!;
    expect(row.text).toBe(`plugin 5.20.0 is behind ShieldCortex ${CLI}`);
    for (const r of summary.rows) expect(r.text).not.toMatch(/started without|isn't running the plugin|isn\'t running the plugin/);
  });

  it('Sol F1: a measured NEWER selected build (v5.23.0 vs CLI 5.22.1) with an unproven roster is never "behind" and never gets a downgrade or pinned install', () => {
    const sc = check({ onDiskVersion: '5.23.0', liveRoster: null });
    expect(sc.versionProof).toBe(false);
    const result = applied(postState(null), sc, NO_CANARY);
    const ledger = protectionLedgerFromReconcile(result);
    expect(ledger.facts.versionOk).not.toBe(false);
    for (const text of [head(formatReconcileReport(result)), head(formatReconcileReport(result, { compact: true })), ledger.detail.join('\n'), String(ledger.facts.nextCommand ?? '')]) {
      expect(text).not.toMatch(/behind|downgrade/i);
      expect(text).not.toMatch(INSTALL);
    }
    const v = summariseRepair({ applied: true, canaryConsented: false, expectedVersion: CLI, selfCheck: { ok: false, rosterState: 'unproven', canaryProof: false, versionProof: false, selectedCopyVersion: '5.23.0' } });
    expect(v.nextCommand ?? '').not.toMatch(INSTALL);
    expect(v.headline).not.toMatch(/behind|older/i);
    const screen = buildUpdateSummary({
      fromVersion: '5.21.0', toVersion: CLI, packageState: 'updated', engine: { ok: true },
      plugin: { status: 'ok' }, skill: { status: 'ok' }, hook: { status: 'ok' }, hermes: { status: 'skip' }, guardOn: false,
      protection: { status: ledger.status, ...ledger.facts },
    });
    expect(screen.rows.find((r) => r.label === 'OpenClaw')!.text).not.toMatch(/behind/);
  });

  it('control: a selected copy measured OLDER still reports "behind" on the update screen, by its own version', () => {
    const sc = check({ onDiskVersion: '5.20.0', liveRoster: null });
    const ledger = protectionLedgerFromReconcile(applied(postState(CLI), sc, NO_CANARY));
    expect(ledger.facts.versionOk).toBe(false);
    expect(ledger.facts.versionUnconfirmed).toBeUndefined();
    expect(ledger.facts.pluginVersion).toBe('5.20.0');
    const summary = buildUpdateSummary({
      fromVersion: '5.21.0', toVersion: CLI, packageState: 'updated', engine: { ok: true },
      plugin: { status: 'ok' }, skill: { status: 'ok' }, hook: { status: 'ok' }, hermes: { status: 'skip' }, guardOn: false,
      protection: { status: ledger.status, ...ledger.facts },
    });
    expect(summary.rows.find((r) => r.label === 'OpenClaw')!.text).toBe(`plugin 5.20.0 is behind ShieldCortex ${CLI}`);
  });
});

// ── 3. Version, source and selected copy from one observation ──────────────

describe('#1180 (3): the version the report names is the self-check reader\'s own reading of the selected copy', () => {
  it('a known wrong source read at v5.23.0, while another reader\'s post-state says v5.21.0: the source line names v5.23.0, never v5.21.0', () => {
    const sc = check({ onDiskWrongSource: true, onDiskMeasuredVersion: '5.23.0', onDiskReason: 'the copy OpenClaw selected (v5.23.0) was installed from clawhub, not npm' });
    expect(sc.selectedCopyVersion).toBe('5.23.0');
    const post = { ...postState(null), installedVersion: '5.21.0', installedVersionSource: 'selected-build' as const };
    const result = applied(post, sc, NO_CANARY);
    const ledger = protectionLedgerFromReconcile(result);
    for (const text of [head(formatReconcileReport(result)), head(formatReconcileReport(result, { compact: true })), ledger.detail.join('\n')]) {
      expect(text).toMatch(/\(v5\.23\.0\) was not installed from npm or a local path/);
      expect(text).not.toMatch(/5\.21\.0/);
      expect(text).not.toMatch(DOWNGRADE);
    }
    expect(ledger.facts.pluginVersion).toBe('5.23.0');
  });

  it('a passing version proof on the selected v5.22.1, an older 5.20.0 copy elsewhere: the chip and facts name v5.22.1', () => {
    const sc = check({ onDiskVersion: CLI, canary: LIVE_PROBE });
    expect(sc.versionProof).toBe(true);
    const result = applied(postState('5.20.0'), sc, LIVE_PROBE);
    expect(protectionLedgerFromReconcile(result).facts.pluginVersion).toBe(CLI);
    const compact = formatReconcileReport(result, { compact: true }).join('\n');
    expect(compact).toMatch(/\bv5\.22\.1\b/);
    expect(compact).not.toMatch(/5\.20\.0/);
  });

  it('this run\'s update step installed v5.22.1, but the selected copy reads v5.20.0: the facts name the selected v5.20.0', () => {
    const sc = check({ onDiskVersion: '5.20.0' });
    const result = applied(postState(CLI), sc, NO_CANARY, [{ kind: 'openclaw-update', ok: true, detail: `installed ${PKG}@${CLI}` }]);
    expect(protectionLedgerFromReconcile(result).facts.pluginVersion).toBe('5.20.0');
  });

  it('the major-upgrade lag is judged on the selected copy: selected 4.0.0 under a loaded gateway, 5.21.0 elsewhere ⇒ main\'s lag class, not a downgrade fault', () => {
    const sc = check({ onDiskVersion: '4.0.0', canary: LIVE_PROBE });
    const ledger = protectionLedgerFromReconcile(applied(postState('5.21.0'), sc, LIVE_PROBE));
    expect(ledger.outcome).toBe('protected-unproven');
    expect(ledger.facts.pluginVersion).toBe('4.0.0');
  });

  it('and the reverse: selected 5.20.0 (one minor behind) on a loaded gateway, 4.0.0 elsewhere ⇒ the downgrade fault of the selected copy, not the other copy\'s lag', () => {
    const sc = check({ onDiskVersion: '5.20.0', canary: LIVE_PROBE });
    const ledger = protectionLedgerFromReconcile(applied(postState('4.0.0'), sc, LIVE_PROBE));
    expect(ledger.outcome).toBe('unprotected');
    expect(ledger.facts.pluginVersion).toBe('5.20.0');
  });

  it('an empty selected folder beside another folder\'s build: unread, the other build never reported as the selected one', () => {
    const sc = check({ onDiskReason: 'the folder OpenClaw selected holds no plugin build' });
    expect(sc).toMatchObject({ versionProof: false, versionUnread: true });
    expect(sc.selectedCopyVersion).toBeUndefined();
    const result = applied(postState('5.21.0'), sc, NO_CANARY);
    const ledger = protectionLedgerFromReconcile(result);
    expect(ledger.facts.pluginVersion).toBeNull();
    for (const text of [formatReconcileReport(result, { compact: true }).join('\n'), ledger.detail.join('\n')]) {
      expect(text).not.toMatch(/5\.21\.0/);
    }
  });
});
