import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { describe, expect, it } from '@jest/globals';

import { checkGuardPosture } from '../doctor.js';
import * as doctorReport from '../doctor-report.js';
import type { DoctorReportItem } from '../doctor-report.js';
import type { PostureReport } from '../../guard/posture-switch.js';
import {
  HOST_TABLE_GATE_LEGEND,
  formatHostTable,
  type HostGatePlanes,
  type HostRow,
  type HostTable,
} from '../../setup/host-table.js';

/**
 * #1014, first slice: the words under HOSTS and beside the exit line in plain
 * English. Display only. The full legend stays behind `--verbose`.
 */
const row = (id: HostRow['id'], label: string): HostRow => ({
  id, label, kind: 'bound', present: true, wired: true, wireCommand: 'x', unwireCommand: 'x',
});
const table: HostTable = { home: '/fixture', rows: [row('claude', 'Claude Code'), row('openclaw', 'OpenClaw')] };

const base: HostGatePlanes = { signedEnabled: false, signedEnforce: false, claudeWired: false, openclaw: 'unknown' };
const watch: HostGatePlanes = { ...base, signedEnabled: true, claudeWired: true };
const enforce: HostGatePlanes = { ...watch, signedEnforce: true };

const CLOSING = '  These are settings, not a live test. More: shieldcortex doctor --verbose';
const GUARD_OFF = "  Guard off: overall, not set to block. A tool's own setting can still differ.";
const GUARD_ON = '  Guard on: Action Guard is set to block dangerous calls.';
const GUARD_MIXED = '  Guard mixed: Action Guard is not the same everywhere on this host.';
const OFF = '  off: Action Guard is not switched on for that tool.';
const OBSERVE = "  observe-only: OpenClaw's plugin settings turn blocking off, unless locked on.";
const ENFORCING = '  enforcing: one settings check lets that tool block, but it still may not.';
const ADVISORY = '  advisory: Claude Code only warns, except on the worst calls and guard changes.';
const UNKNOWN = '  unknown: doctor cannot confirm the signed settings yet. It does not mean off.';

const failedCheckLines = (...args: Parameters<typeof doctorReport.failedCheckLines>): string[] =>
  doctorReport.failedCheckLines(...args);

/** What prints between the blank line after the host rows and the end. */
function legend(planes: HostGatePlanes, verbose = false): string[] {
  const lines = formatHostTable(table, '0.0.0', planes, { verbose });
  return lines.slice(2 + table.rows.length + 1);
}

describe('#1014 HOSTS legend, default output: only the words this run shows', () => {
  it.each<[string, HostGatePlanes, string[]]>([
    ['off + off', { ...base, claudeWired: true, openclaw: 'off' }, [GUARD_OFF, OFF, CLOSING]],
    ['off + observe-only (#651)', { ...base, openclaw: 'observe-only' }, [GUARD_OFF, OBSERVE, CLOSING]],
    ['off + enforcing', { ...base, openclaw: 'enforcing' }, [GUARD_OFF, ENFORCING, CLOSING]],
    ['advisory', watch, [ADVISORY, CLOSING]],
    ['advisory + observe-only (#1122)', { ...watch, openclaw: 'observe-only' }, [ADVISORY, OBSERVE, CLOSING]],
    // Watch only: the OpenClaw row reads its plugin entry, which does not carry it.
    ['advisory + enforcing', { ...watch, openclaw: 'enforcing', postureMismatch: false, postureNodeReference: 'advisory' },
      [ADVISORY, ENFORCING, CLOSING]],
    // A hand-edited config: the row reads the strict view, the hook runs the file.
    ['off + Claude Code enforcing', { ...enforce, postureMismatch: false, postureNodeReference: 'off' },
      [GUARD_OFF, ENFORCING, CLOSING]],
    ['on + enforcing', { ...enforce, openclaw: 'enforcing' }, [GUARD_ON, ENFORCING, CLOSING]],
    ['on, but only once ready', { ...enforce, postureMismatch: false, postureNodeReference: 'enforce-when-ready' },
      ['  Guard on: set to block dangerous calls once its readiness checks pass.', ENFORCING, CLOSING]],
    ['on by policy lock + observe-only',
      { ...enforce, openclaw: 'observe-only', postureMismatch: false, postureNodeReference: 'enforce' },
      [GUARD_ON, ENFORCING, OBSERVE, CLOSING]],
    ['mixed + enforcing + off', { ...enforce, openclaw: 'off' }, [GUARD_MIXED, ENFORCING, OFF, CLOSING]],
    ['mixed + off + observe-only', { ...base, claudeWired: true, openclaw: 'observe-only', postureMismatch: true },
      [GUARD_MIXED, OFF, OBSERVE, CLOSING]],
    ['unknown header, OpenClaw enforcing', { ...base, signedUnknown: true, openclaw: 'enforcing' },
      [UNKNOWN, ENFORCING, CLOSING]],
    ['unknown', { ...base, claudeWired: true, signedUnknown: true }, [UNKNOWN, CLOSING]],
    ['unknown header, OpenClaw off', { ...base, signedUnknown: true, openclaw: 'off' }, [UNKNOWN, OFF, CLOSING]],
  ])('%s', (_name, planes, expected) => {
    expect(legend(planes)).toEqual(expected);
  });

  it('is at most 4 lines for every combination of planes, and names no config key', () => {
    const bools = [true, false];
    for (const signedEnabled of bools) for (const signedEnforce of bools) for (const claudeWired of bools) {
      for (const openclaw of ['enforcing', 'observe-only', 'off', 'unknown'] as const) {
        for (const postureMismatch of [true, false, undefined]) for (const signedUnknown of bools) {
          const lines = legend({ signedEnabled, signedEnforce, claudeWired, openclaw, postureMismatch, signedUnknown });
          expect(lines.length).toBeLessThanOrEqual(4);
          for (const l of lines) expect(l.length).toBeLessThanOrEqual(80);
          expect(lines.join('\n')).not.toMatch(/actionGuard|interceptor|config\.json|#\d/);
        }
      }
    }
  });

  it('a Guard off header never denies the block setting an enforcing row shows', () => {
    const lines = formatHostTable(table, '0.0.0', { ...base, openclaw: 'enforcing' });
    expect(lines[0]).toMatch(/Guard off$/);
    expect(lines.find((l) => l.startsWith('  OpenClaw'))).toMatch(/enforcing$/);
    const off = lines.find((l) => l.startsWith('  Guard off:'));
    // The header is the overall result; it makes no claim about a named tool.
    expect(off).toMatch(/overall/);
    expect(off).toMatch(/tool's own setting can still differ/);
    expect(off).not.toMatch(/OpenClaw|Claude Code|\bno\b|found/);
  });

  it.each<[string, RegExp, HostGatePlanes]>([
    ['mixed', /Guard mixed$/, { ...enforce, openclaw: 'off' }],
    ['unknown', /Guard unknown$/, { ...base, signedUnknown: true, openclaw: 'enforcing' }],
  ])('under a Guard %s header, enforcing never says the header settles it', (_name, header, planes) => {
    const lines = formatHostTable(table, '0.0.0', planes);
    expect(lines[0]).toMatch(header);
    const enforcing = lines.find((l) => l.startsWith('  enforcing:'));
    expect(enforcing).not.toMatch(/Guard|above|header|result|decides/);
    expect(enforcing).toMatch(/may not/);
  });

  it('--verbose prints the full legend and none of the short one', () => {
    for (const openclaw of ['enforcing', 'observe-only', 'off'] as const) {
      expect(legend({ ...enforce, openclaw }, true)).toEqual([...HOST_TABLE_GATE_LEGEND]);
    }
  });

  it('changes nothing above the legend', () => {
    const planes: HostGatePlanes = { ...enforce, openclaw: 'observe-only' };
    const head = 2 + table.rows.length + 1;
    expect(formatHostTable(table, '0.0.0', planes).slice(0, head))
      .toEqual(formatHostTable(table, '0.0.0', planes, { verbose: true }).slice(0, head));
  });
});

describe('#1014 failed checks named beside the exit line', () => {
  const fail = (label: string, extra: Partial<DoctorReportItem> = {}): DoctorReportItem =>
    ({ label, status: 'fail', message: 'm', ...extra });

  it('a posture mismatch says it may be deliberate and points at a read-only command', () => {
    const report: PostureReport = {
      signed: 'enforce', integrity: 'valid', graded: 'enforce', gradedKey: null, verdict: 'mismatch',
      planes: [
        { plane: 'claude', label: 'Claude Code hook', posture: 'enforce', source: 's', overrides: [] },
        { plane: 'openclaw', label: 'OpenClaw plugin', posture: 'off', source: 's', overrides: [] },
      ],
      reference: null, hermesTighter: false, hermesLooser: false, nodeMismatch: true, nodeReference: null,
      signedRaiseTurnsPlaneUp: false,
    };
    // An untrusted signed config may be tampering: never "on purpose".
    const untrusted = failedCheckLines([checkGuardPosture({ report: { ...report, signed: null, integrity: 'tampered' } })], 200);
    expect(untrusted.join('\n')).not.toMatch(/on purpose|decide/);
    expect(untrusted[1]).toMatch(/^  Next: .*resolve the `Action guard config integrity` row first\.$/);

    const checked = checkGuardPosture({ report });
    expect(checked.status).toBe('fail');
    const text = failedCheckLines([checked], 200).join('\n');
    expect(text).toBe([
      'Failed: Action guard posture. Action Guard is not the same everywhere on this host.',
      '  This may be on purpose; doctor cannot tell, and fails either way.',
      '  Next: run `shieldcortex guard posture` to see the setting for each tool, then decide which you want.',
    ].join('\n'));
    expect(text).not.toMatch(/action-guard-enable|action-guard-enforce|iron-dome activate|protect/);
  });

  it('quotes a fix whole however long it is, and points at FAILURES only without one', () => {
    expect(failedCheckLines([fail('Skill', { fix: 'Run `shieldcortex repair`.' })], 200)).toEqual([
      'Failed: Skill.', '  Next: Run `shieldcortex repair`.',
    ]);
    const long = `Do not run \`shieldcortex config\`. ${'Review the file. '.repeat(20)}`.trim();
    expect(failedCheckLines([fail('A', { fix: long })], 60).join(' ').replace(/\s+/g, ' ')).toBe(`Failed: A. Next: ${long}`);
    expect(failedCheckLines([fail('B')], 200)).toEqual(['Failed: B.', '  Next: see the reason for this check under FAILURES above.']);
  });

  it('names every failed check, ignores the rest, and wraps to the width', () => {
    const rows = [fail('One'), { ...fail('Two'), status: 'warn' as const }, fail('Three'), fail('Four'), fail('Five')];
    const lines = failedCheckLines(rows, 60);
    for (const l of lines) expect(l.length).toBeLessThanOrEqual(60);
    expect(lines.filter((l) => l.startsWith('Failed: '))).toHaveLength(3);
    expect(lines[lines.length - 1]).toBe('Also failed: Five.');
    expect(lines.join('\n')).not.toContain('Two');
  });

  it('a failure that may be on purpose keeps that line and its next step after three others', () => {
    const rows = [
      fail('One'), fail('Two'), fail('Three'), fail('Four'),
      fail('Plugin', { fix: 'Run `x`.', failNote: { what: 'It is switched off.', mayBeDeliberate: true } }),
      fail('Six'),
    ];
    expect(failedCheckLines(rows, 200).slice(6)).toEqual([
      'Failed: Plugin. It is switched off.',
      '  This may be on purpose; doctor cannot tell, and fails either way.',
      '  Next: Run `x`.',
      'Also failed: Four, Six.',
    ]);
  });

  it('runDoctor passes --verbose to the legend, and prints the names only after a failed-check exit line', () => {
    const src = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'doctor.ts'), 'utf8');
    expect(src).toMatch(/formatHostTable\([^;]*readHostGatePlanesWithPosture\(\), \{ verbose \}\)/);
    const tail = src.slice(src.lastIndexOf('exit ${exitCode}'));
    expect(tail).toMatch(/if \(failures > 0\)[\s\S]{0,120}failedCheckLines\(displayRows/);
  });
});
