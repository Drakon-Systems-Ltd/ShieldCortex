import { afterEach, beforeEach, describe, expect, it } from '@jest/globals';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

/**
 * The OpenClaw hook remembers the scan result of each hook file by its content.
 * A result from an older scanner does not count: the file is scanned once more,
 * and the new result is the one that is kept.
 *
 * It reads the verdict from its own line in that result, and from nowhere else.
 *
 * The real handler runs in a child process with its own home folder. `npx` is a
 * stub that answers with a fixed scan result and counts the calls.
 */

const HOOK_DIR = fileURLToPath(new URL('../../hooks/openclaw/cortex-memory', import.meta.url));
const HOOK_MD = '# Table hook\n\nFormats tables.\n';
const HASH = createHash('sha256').update(HOOK_MD).digest('hex');

let home: string;
beforeEach(() => { home = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-hook-generation-')); });
afterEach(() => { fs.rmSync(home, { recursive: true, force: true }); });

const file = (...parts: string[]): string => {
  const full = path.join(home, ...parts);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  return full;
};
const cacheFile = (): string => file('.shieldcortex', 'openclaw-hook-scan-cache.json');

/** Start an agent once: the warnings it was given and how many files were scanned. */
function bootstrap(answer: string): { warnings: string[]; scans: number } {
  const calls = file('calls.txt');
  fs.writeFileSync(calls, '');
  for (const name of ['npx', 'mcporter']) {
    fs.writeFileSync(file('bin', name), [
      '#!/usr/bin/env node',
      `require('node:fs').appendFileSync(${JSON.stringify(calls)}, process.argv.includes('scan_skill') ? 'x' : '');`,
      `process.stdout.write(${JSON.stringify(`${answer}\n`)});`,
    ].join('\n'), { mode: 0o755 });
  }
  const handler = ts.transpileModule(fs.readFileSync(path.join(HOOK_DIR, 'handler.ts'), 'utf8'), {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  fs.writeFileSync(file('hook', 'handler.mjs'), handler);
  fs.copyFileSync(path.join(HOOK_DIR, 'runtime.mjs'), file('hook', 'runtime.mjs'));
  const out = file('out.json');
  fs.writeFileSync(file('hook', 'drive.mjs'), [
    "import fs from 'node:fs';",
    "import handler from './handler.mjs';",
    'const bootstrapFiles = [];',
    "await handler({ type: 'agent', action: 'bootstrap', context: { bootstrapFiles } });",
    `fs.writeFileSync(${JSON.stringify(out)}, JSON.stringify(bootstrapFiles.map((f) => f.content)));`,
  ].join('\n'));
  execFileSync(process.execPath, [file('hook', 'drive.mjs')], {
    timeout: 60_000,
    stdio: 'pipe',
    env: {
      PATH: `${path.join(home, 'bin')}${path.delimiter}${process.env.PATH ?? ''}`,
      HOME: home,
      USERPROFILE: home,
      SHIELDCORTEX_CONFIG_DIR: path.join(home, '.shieldcortex'),
      SHIELDCORTEX_SKIP_SELF_HEAL: '1',
    },
  });
  return { warnings: JSON.parse(fs.readFileSync(out, 'utf8')), scans: fs.readFileSync(calls, 'utf8').length };
}

// The stub is a script with a #! line, which Windows cannot start.
(process.platform === 'win32' ? describe.skip : describe)('the stored scan result of a hook file', () => {
  beforeEach(() => {
    fs.writeFileSync(file('.openclaw', 'hooks', 'table-hook', 'HOOK.md'), HOOK_MD);
    fs.writeFileSync(file('.shieldcortex', 'config.json'), JSON.stringify({ binaryPath: '/nonexistent/index.js' }));
  });

  it('counts only when this generation of the scanner stored it', () => {
    fs.writeFileSync(cacheFile(), JSON.stringify({ [HASH]: 'clean' }));
    const first = bootstrap('**Safe:** No');
    expect(first.scans).toBe(1);
    expect(first.warnings.join('\n')).toContain('table-hook: HOOK.md flagged as unsafe');

    // Scanned once: the next start uses the new result, whatever another scan would say.
    const second = bootstrap('**Safe:** Yes');
    expect(second.scans).toBe(0);
    expect(second.warnings).toEqual(first.warnings);
  }, 130_000);

  const report = (...lines: string[]): string => ['## Skill Scan: table-hook', '', ...lines, '**Scan Time:** 1ms', '', 'done'].join('\n');
  const stored = (): string[] => (fs.existsSync(cacheFile()) ? Object.values(JSON.parse(fs.readFileSync(cacheFile(), 'utf8'))) : []);

  it.each([
    ['in the report', report('**Format:** hook-md', '**Safe:** No'), true],
    ['without bold marks', report('Safe: No'), true],
    ['with Windows line ends', report('**Safe:** No').replaceAll('\n', '\r\n'), true],
    ['below a name that ends the same way', report('**Safe:** No').replace('table-hook', 'table-hook Safe: Yes'), true],
    ['above a line that says the same in words', report('**Safe:** Yes', 'It says Safe: No in the text.'), false],
  ])('is read from the verdict line: %s', (_label, answer, unsafe) => {
    expect(bootstrap(answer).warnings.join('\n').includes('table-hook: HOOK.md flagged as unsafe')).toBe(unsafe);
    expect(stored()).toEqual([unsafe ? 'unsafe' : 'clean']);
  }, 70_000);

  it.each([
    ['there is no such line', report('Safe: No, see below', 'Not Safe: No')],
    ['there are two with different values', report('**Safe:** Yes', '**Safe:** No')],
    ['there are two with the same value', report('**Safe:** Yes', 'Safe: Yes')],
  ])('is not stored when %s', (_label, answer) => {
    expect(bootstrap(answer).scans).toBe(1);
    expect(stored()).toEqual([]);
  }, 70_000);
});
