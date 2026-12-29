/**
 * The memory-file scanner and the Cloud quarantine sync: the real scanner on
 * scratch folders, the real scan, and a `fetch` that records every request.
 */
import { afterAll, afterEach, beforeEach, describe, expect, it, jest } from '@jest/globals';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

// The path is in the scanned title, so the name of the temp folder could decide the verdict.
const root = mkdtempSync(join(process.platform === 'win32' ? tmpdir() : '/tmp', 'sc-memory-file-scan-'));
const home = join(root, 'home');
const project = join(root, 'project');
const file = join(home, '.cursor', 'memories', 'note.md');
mkdirSync(join(home, '.cursor', 'memories'), { recursive: true });
mkdirSync(project);

// `scanMemories()` takes no folder, so the home folder it asks for is the scratch
// one. This must be in place before a module that reads it is loaded.
const actualOs = await import('os');
const scratchOs = { ...actualOs, homedir: () => home };
jest.unstable_mockModule('os', () => ({ ...scratchOs, default: scratchOs }));

const {
  AUDIT_PATH,
  QUARANTINE_PATH,
  closeCloudDatabase,
  expectNoWord,
  init,
  openCloudDatabase,
  quarantineBodies,
  requests,
  setControls,
  settle,
} = await import('./quarantine-cloud-harness.js');
const { scanMemories, scanMemoryFilesDetailed } = await import('../../audit/memory-scanner.js');

const TEXT = 'Marblewick gangplank plan';

/** Each scan returns the paths it flagged, and says how many files it read. */
const SCANS: Array<[string, () => { read: number; flagged: Array<string | undefined> }]> = [
  ['scanMemories', () => {
    const result = scanMemories();
    return { read: result.itemsScanned, flagged: result.findings.map((finding) => finding.filePath) };
  }],
  ['scanMemoryFilesDetailed', () => {
    const result = scanMemoryFilesDetailed({ homeDir: home, cwd: project });
    return { read: result.summary.total, flagged: result.files.map((scanned) => scanned.path) };
  }],
];

const lastAuditRow = () => init.getDatabase()
  .prepare('SELECT firewall_result, sensitivity_level FROM defence_audit ORDER BY id DESC LIMIT 1')
  .get() as { firewall_result: string; sensitivity_level: string };

beforeEach(() => {
  openCloudDatabase({ projectMode: 'all', projects: [] });
  jest.spyOn(process, 'cwd').mockReturnValue(project);
});
afterEach(() => closeCloudDatabase());
afterAll(() => rmSync(root, { recursive: true, force: true }));

describe('the text of a memory file that the scan holds', () => {
  it.each(SCANS)('is sent once, with its text: %s', async (_name, scan) => {
    // The path of the file is in the scanned title and can have any level.
    setControls({ excludeSensitive: false });
    writeFileSync(file, TEXT);

    expect(scan()).toEqual({ read: 1, flagged: [file] });
    await settle();

    const { firewall_result, sensitivity_level } = lastAuditRow();
    expect(firewall_result).toBe('QUARANTINE');
    expect(quarantineBodies()).toEqual([expect.objectContaining({
      original_content: TEXT, sensitivity_level, content_redacted: false,
    })]);
  });

  it.each(SCANS)('is not sent when sensitive items are filtered and it is at least CONFIDENTIAL: %s', async (_name, scan) => {
    writeFileSync(file, `${TEXT}. Sort code 20-00-00.`);

    expect(scan()).toEqual({ read: 1, flagged: [file] });
    await settle();

    // The path of the scratch folder is in the title and can raise the level.
    const { firewall_result, sensitivity_level } = lastAuditRow();
    expect(firewall_result).toBe('QUARANTINE');
    expect(['CONFIDENTIAL', 'RESTRICTED']).toContain(sensitivity_level);
    expect(requests(QUARANTINE_PATH)).toEqual([]);
    expect(requests(AUDIT_PATH)).toHaveLength(1);
    expectNoWord(['Marblewick', '20-00-00']);
  });
});
