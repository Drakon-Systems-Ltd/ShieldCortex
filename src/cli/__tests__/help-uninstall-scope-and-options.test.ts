/**
 * Help text only (docs audit 2026-12-07, findings N3 and N4).
 *
 * N3 — the top-level command list called `uninstall` project-scoped while its
 *      own help (and uninstallAll) remove host-wide state: the background
 *      service and every host integration.
 * N4 — usage lines omitted flags the same command's parser reads:
 *      xray --sarif / --ci / --threshold=LEVEL, service uninstall --clean-logs.
 *
 * Nothing here runs a command. Each documented flag is checked against the
 * parser SOURCE so the usage line cannot drift ahead of what is parsed.
 */
import { describe, it, expect } from '@jest/globals';
import * as fs from 'fs';
import * as path from 'path';
import { fileURLToPath } from 'url';
import { SERVICE_HELP, XRAY_HELP } from '../dispatch-help.js';
import { UNINSTALL_HELP } from '../../setup/uninstall.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const read = (...p: string[]) => fs.readFileSync(path.join(repoRoot, ...p), 'utf-8');
const usageLine = (help: string) => help.split('\n')[0];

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

describe('N4 — xray usage lists every flag the parser reads', () => {
  const parser = read('src', 'xray', 'index.ts');
  const usage = usageLine(XRAY_HELP);

  it.each([
    ['--deep', "flags.has('--deep')"],
    ['--json', "flags.has('--json')"],
    ['--markdown', "flags.has('--markdown')"],
    ['--sarif', "flags.has('--sarif')"],
    ['--ci', "flags.has('--ci')"],
    ['--threshold=LEVEL', "a.startsWith('--threshold=')"],
    ['--watch', "flags.has('--watch')"],
  ])('%s is in the usage line and read by handleXRayCommand', (flag, parserText) => {
    expect(usage).toContain(`[${flag}]`);
    expect(parser).toContain(parserText);
  });

  it('keeps the option rows for the three flags that were missing from usage', () => {
    expect(XRAY_HELP).toMatch(/^ {2}--sarif\s/m);
    expect(XRAY_HELP).toMatch(/^ {2}--ci\s/m);
    expect(XRAY_HELP).toMatch(/^ {2}--threshold=LEVEL\s/m);
  });
});

describe('N4 — service usage lists --clean-logs', () => {
  const parser = read('src', 'service', 'install.ts');

  it('the parser reads --clean-logs on the uninstall verb', () => {
    expect(parser).toMatch(
      /case 'uninstall':\s*await uninstallService\(\{ cleanLogs: process\.argv\.includes\('--clean-logs'\)/,
    );
  });

  it('service --help usage carries it and keeps the mode flags', () => {
    const usage = usageLine(SERVICE_HELP);
    expect(usage).toContain('[--dashboard|--api|--headless]');
    expect(usage).toContain('[--clean-logs]');
    expect(SERVICE_HELP).toMatch(/uninstall\s+Remove the service \(--clean-logs also removes its log files\)/);
  });

  it("the handler's own one-line usage is the same line", () => {
    const m = parser.match(/const SERVICE_USAGE = '([^']+)';/);
    expect(m?.[1]).toBe(usageLine(SERVICE_HELP));
  });
});
