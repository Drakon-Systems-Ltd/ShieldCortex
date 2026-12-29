/**
 * Help text only (docs audit 2026-12-07, findings N3 and N4).
 *
 * N3 — the top-level command list called `uninstall` project-scoped while its
 *      own help (and uninstallAll) remove host-wide state: the background
 *      service and every host integration.
 * N4 — usage lines omitted flags the same command reads:
 *      xray --sarif / --ci / --threshold=LEVEL, service uninstall --clean-logs.
 *
 * Review round 2: a flag is shown only on the form that honours it. `xray
 * --watch` returns before SARIF output and the --ci gate, so the watch form
 * carries --deep and --json only; `service` reads --clean-logs on `uninstall`
 * and the mode flags on `install` / `repair`.
 *
 * Nothing here runs a command. The flags named below are checked against the
 * handler SOURCE so the usage cannot show one the handler does not read. This
 * is not an exhaustive list of what the handlers accept: aliases such as
 * `xray --format=sarif` and `service --worker` are read but not shown.
 */
import { describe, it, expect } from '@jest/globals';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
import { SERVICE_HELP, XRAY_HELP } from '../dispatch-help.js';
import { UNINSTALL_HELP } from '../../setup/uninstall.js';
import { SERVICE_USAGE } from '../../service/install.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
/** Source text with LF line endings, so the slices below work on a CRLF checkout too. */
const read = (...p: string[]) => fs.readFileSync(path.join(repoRoot, ...p), 'utf-8').replace(/\r\n/g, '\n');
/** The usage block: every line up to the first blank one. */
const usageBlock = (help: string) => help.split('\n\n')[0];
const usageForms = (help: string) => usageBlock(help).split('\n');

describe('N3 — top-level help states the real scope of uninstall', () => {
  const src = read('src', 'index.ts');
  const start = src.indexOf('${cyan}uninstall${reset}');
  const entry = src.slice(start, src.indexOf('${cyan}openclaw${reset}', start));

  it('the uninstall entry was found', () => {
    expect(start).toBeGreaterThan(0);
    expect(entry.length).toBeGreaterThan(0);
  });

  it('is not described as project-scoped', () => {
    expect(entry).not.toMatch(/\bproject\b/i);
  });

  it('names the host, the service and the integrations, and points at its own help', () => {
    expect(entry).toMatch(/from this host/);
    expect(entry).toMatch(/service/);
    expect(entry).toMatch(/integrations/);
    expect(entry).toMatch(/uninstall --help/);
  });

  it("agrees with uninstall's own help on host scope", () => {
    expect(UNINSTALL_HELP).toMatch(/Remove ShieldCortex from this host: background service/);
  });
});

describe('N4 — xray usage shows each documented flag on the form that honours it', () => {
  const parser = read('src', 'xray', 'index.ts');
  const forms = usageForms(XRAY_HELP);
  // The scan form is the first usage line; the watch form is the second.
  const scanForm = forms[0] ?? '';
  const watchForm = forms[1] ?? '';

  it('has one scan form and one watch form', () => {
    expect(forms).toHaveLength(2);
    expect(scanForm).toMatch(/^Usage: shieldcortex xray <target> /);
    expect(watchForm).toMatch(/^ {7}shieldcortex xray <directory> --watch /);
  });

  it.each([
    ['--deep', "flags.has('--deep')"],
    ['--json', "flags.has('--json')"],
    ['--markdown', "flags.has('--markdown')"],
    ['--sarif', "flags.has('--sarif')"],
    ['--ci', "flags.has('--ci')"],
    ['--threshold=LEVEL', "a.startsWith('--threshold=')"],
  ])('%s is on the scan form and read by handleXRayCommand', (flag, parserText) => {
    expect(scanForm).toContain(`[${flag}]`);
    expect(parser).toContain(parserText);
  });

  it('the scan form does not offer --watch', () => {
    expect(scanForm).not.toContain('--watch');
  });

  it('the watch form takes a directory, --deep and --json and nothing else', () => {
    expect(parser).toContain("flags.has('--watch')");
    expect(watchForm.trim()).toBe('shieldcortex xray <directory> --watch [--deep] [--json]');
  });

  it.each(['--sarif', '--ci', '--threshold', '--markdown'])('the watch form does not offer %s', (flag) => {
    expect(watchForm).not.toContain(flag);
  });

  it('the watch branch passes only deep and json, and returns before the output and --ci code', () => {
    const start = parser.indexOf('if (watchMode) {');
    const end = parser.indexOf('\n  }\n', start);
    const branch = parser.slice(start, end);
    expect(start).toBeGreaterThan(0);
    expect(end).toBeGreaterThan(start);
    expect(branch).toContain('await watchDirectory(resolved, deep, { json: jsonOutput });');
    expect(branch).toMatch(/return;\s*$/);
    expect(branch).not.toMatch(/sarifOutput|markdownOutput|ciMode|ciThreshold/);
    expect(parser.indexOf('if (sarifOutput)')).toBeGreaterThan(start);
    expect(parser.indexOf('if (ciMode)')).toBeGreaterThan(start);
  });

  it('keeps the option rows for the three flags that were missing from usage', () => {
    expect(XRAY_HELP).toMatch(/^ {2}--sarif\s/m);
    expect(XRAY_HELP).toMatch(/^ {2}--ci\s/m);
    expect(XRAY_HELP).toMatch(/^ {2}--threshold=LEVEL\s/m);
  });

  it('the --watch row says which flags it takes', () => {
    expect(XRAY_HELP).toMatch(/^ {2}--watch\s.*--deep and --json only/m);
  });
});

describe('N4 — service usage binds each flag to the verb that reads it', () => {
  const parser = read('src', 'service', 'install.ts');
  const forms = usageForms(SERVICE_HELP);
  const formsWith = (text: string) => forms.filter((l) => l.includes(text));

  it('the handler reads --clean-logs on the uninstall verb only', () => {
    expect(parser).toMatch(
      /case 'uninstall':\s*await uninstallService\(\{ cleanLogs: process\.argv\.includes\('--clean-logs'\)/,
    );
    expect(parser.match(/'--clean-logs'/g)).toHaveLength(1);
  });

  it('the handler reads the mode flags on install and repair only', () => {
    expect(parser).toMatch(/case 'install':\s*await installService\(\{ mode: parseServiceModeArgs\(args\)/);
    expect(parser).toMatch(/case 'repair':\s*await repairService\(\{ mode: parseServiceModeArgs\(args\)/);
    expect(parser.match(/parseServiceModeArgs\(args\)/g)).toHaveLength(2);
  });

  it('--clean-logs appears only on the uninstall form', () => {
    expect(formsWith('--clean-logs')).toEqual(['       shieldcortex service uninstall [--clean-logs]']);
  });

  it('the mode flags appear only on the install/repair form', () => {
    expect(formsWith('--dashboard')).toEqual([
      'Usage: shieldcortex service <install|repair> [--dashboard|--api|--headless]',
    ]);
    expect(formsWith('--api')).toHaveLength(1);
    expect(formsWith('--headless')).toHaveLength(1);
  });

  it('status takes no flag, and every verb has a form', () => {
    expect(forms).toContain('       shieldcortex service status');
    expect(forms).toHaveLength(3);
  });

  it('service --help keeps the uninstall row that explains --clean-logs', () => {
    expect(SERVICE_HELP).toMatch(/uninstall\s+Remove the service \(--clean-logs also removes its log files\)/);
  });

  it("the handler's own standalone usage is the same block", () => {
    expect(SERVICE_USAGE).toBe(usageBlock(SERVICE_HELP));
  });
});
