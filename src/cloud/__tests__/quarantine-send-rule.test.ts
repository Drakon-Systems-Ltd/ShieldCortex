/**
 * What may be sent to Cloud's quarantine: the caller says what the text is, one
 * gate applies the Cloud sync settings to the stored values, and the strictest
 * value decides. A stopped merge, update or enrichment sends its audit entry only.
 */
import { afterEach, beforeAll, beforeEach, describe, expect, it, jest } from '@jest/globals';
import type { MemoryInput } from '../../memory/types.js';
import type { CloudSyncControls } from '../config.js';
import type { QuarantineMemoryValues, QuarantineSyncEntry } from '../quarantine-sync.js';
import {
  AUDIT_PATH,
  QUARANTINE_PATH,
  add,
  addHeld,
  closeCloudDatabase,
  config,
  databasePath,
  expectNoWord,
  freshSource,
  gate,
  init,
  lifecycle,
  openCloudDatabase,
  pipeline,
  quarantineBodies,
  queuedKinds,
  recordRequests,
  requests,
  retryQueue,
  rowsOf,
  sent,
  setAnswer,
  startRecording,
  settle,
  store,
  type CloudAnswer,
} from './quarantine-cloud-harness.js';

const KEPT = { title: 'Marblewick', content: 'Thornapple quayside Ivorysedge', tags: ['ferntag'] };
const REMOVED = { title: 'Cobblestane', content: 'Zephyrine lanternlight Umbervale', tags: ['mosstag'] };
const KEPT_WORDS = ['Marblewick', 'Thornapple', 'quayside', 'Ivorysedge', 'ferntag'];
const REMOVED_WORDS = ['Cobblestane', 'Zephyrine', 'lanternlight', 'Umbervale', 'mosstag'];
const CHANGE_WORDS = ['gangplank', 'Willowmere'];
const ALL_WORDS = [...KEPT_WORDS, ...REMOVED_WORDS, ...CHANGE_WORDS];

/** The stored values a memory can have. */
const STORED: Record<string, Partial<MemoryInput>> = {
  ordinary: {},
  excluded: { cloudExcluded: true },
  CONFIDENTIAL: { sensitivityLevel: 'CONFIDENTIAL' },
  RESTRICTED: { sensitivityLevel: 'RESTRICTED' },
  'in a filtered project': { project: 'hidden' },
};

function addStored(text: typeof KEPT, stored: string): number {
  const values = STORED[stored];
  const id = add({ ...text, ...values });
  if (values.sensitivityLevel) store.updateMemory(id, { sensitivityLevel: values.sensitivityLevel });
  return id;
}

function stoppedMerge(kept: number, removed: number): void {
  expect(() => store.mergeMemories(kept, removed)).toThrow(store.MemoryBlockedError);
}

function stoppedUpdate(id: number, change: Partial<MemoryInput>): void {
  expect(() => store.updateMemory(id, change)).toThrow(store.MemoryBlockedError);
}

function stoppedEnrichment(id: number): void {
  lifecycle.clearEnrichmentCooldown(id);
  expect(lifecycle.enrichMemory(id, 'Thornapple quayside gangplank Willowmere')).toEqual({
    enriched: false,
    reason: expect.stringContaining('Enrichment blocked by defence'),
  });
}

/** The audit entry was sent and nothing else, and it names nothing of the memories. */
function expectAuditEntryOnly(): void {
  expect(requests(QUARANTINE_PATH)).toHaveLength(0);
  expect(requests(AUDIT_PATH)).toHaveLength(1);
  expect(sent).toHaveLength(1);
  expect(queuedKinds()).toEqual([]);
  expectNoWord(ALL_WORDS);
  const { entries } = JSON.parse(requests(AUDIT_PATH)[0].body) as { entries: Array<Record<string, unknown>> };
  expect(entries).toHaveLength(1);
  expect(entries[0].firewall_result).toBe('QUARANTINE');
  expect(Object.keys(entries[0]).sort()).toEqual([
    'anomaly_score', 'blocked_patterns', 'device_id', 'device_name', 'firewall_result', 'fragmentation_score',
    'pipeline_duration_ms', 'platform', 'reason', 'sensitivity_level', 'source_identifier', 'source_type',
    'threat_indicators', 'timestamp', 'trust_score',
  ]);
}

beforeEach(() => openCloudDatabase());
afterEach(() => closeCloudDatabase());

describe('a stopped merge', () => {
  const rows: Array<[string, string, string, Partial<CloudSyncControls>]> = [
    ['both memories ordinary', 'ordinary', 'ordinary', {}],
    ['removed memory excluded', 'ordinary', 'excluded', {}],
    ['kept memory excluded', 'excluded', 'ordinary', {}],
    ['removed memory CONFIDENTIAL', 'ordinary', 'CONFIDENTIAL', {}],
    ['removed memory RESTRICTED', 'ordinary', 'RESTRICTED', {}],
    ['kept memory RESTRICTED', 'RESTRICTED', 'ordinary', {}],
    ['removed memory in a filtered project', 'ordinary', 'in a filtered project', {}],
    ['kept memory in a filtered project', 'in a filtered project', 'ordinary', {}],
    ['metadata mode', 'ordinary', 'ordinary', { contentMode: 'metadata' }],
  ];

  it.each(rows)('sends its audit entry only: %s', async (_name, keptValues, removedValues, controls) => {
    config.setCloudSyncControls(controls);
    const kept = addStored(KEPT, keptValues);
    const removed = addStored(REMOVED, removedValues);
    await startRecording();
    const before = rowsOf('memories');

    stoppedMerge(kept, removed);
    await settle();

    expectAuditEntryOnly();
    expect(rowsOf('memories')).toEqual(before);
  });
});

describe('a stopped update', () => {
  const changes: Array<[string, Partial<MemoryInput>]> = [
    ['new text', { content: 'Willowmere gangplank' }],
    ['a new title only', { title: 'Willowmere gangplank' }],
  ];
  const rows = ['ordinary', 'excluded', 'RESTRICTED'].flatMap(
    (stored) => changes.map(([name, change]) => [stored, name, change] as const),
  );

  it.each(rows)('sends its audit entry only: %s memory, %s', async (stored, _name, change) => {
    const id = addStored(KEPT, stored);
    await startRecording();
    const before = rowsOf('memories');

    stoppedUpdate(id, change);
    await settle();

    expectAuditEntryOnly();
    expect(rowsOf('memories')).toEqual(before);
  });
});

describe('a stopped enrichment', () => {
  it.each(['ordinary', 'excluded', 'RESTRICTED'])('sends its audit entry only: %s memory', async (stored) => {
    const id = addStored(KEPT, stored);
    await startRecording();
    const before = rowsOf('memories');

    stoppedEnrichment(id);
    await settle();

    expectAuditEntryOnly();
    expect(rowsOf('memories')).toEqual(before);
  });
});

const HELD_TEXT = { title: 'Marblewick', content: 'Thornapple gangplank Ivorysedge', tags: ['ferntag'] };
const APPROVAL_TEXT = { title: 'Marblewick', content: 'Thornapple and Ivorysedge', tags: ['ferntag'] };
const HELD_CASES = [
  ['held by the scan', HELD_TEXT, () => freshSource()],
  ['held for approval', APPROVAL_TEXT, () => ({ type: 'agent', identifier: 'user-spawned>task-1' } as const)],
] as const;

describe('a new memory that is excluded from Cloud', () => {
  it.each(HELD_CASES)('is held on this device only: %s', async (_name, text, source) => {
    addHeld({ ...text, tags: [...text.tags], cloudExcluded: true }, source());
    await settle();

    expect(requests(QUARANTINE_PATH)).toHaveLength(0);
    expect(sent.map((request) => request.path)).toEqual([AUDIT_PATH]);
    expect(queuedKinds()).toEqual([]);
    expectNoWord(ALL_WORDS);
    expect(rowsOf('quarantine')).toEqual([
      expect.objectContaining({ original_title: text.title, original_content: text.content, status: 'pending' }),
    ]);
  });
});

describe('while Cloud cannot be reached', () => {
  const actions: Array<[string, () => () => void]> = [
    ['a stopped merge', () => {
      const kept = addStored(KEPT, 'ordinary');
      const removed = addStored(REMOVED, 'excluded');
      return () => stoppedMerge(kept, removed);
    }],
    ['a stopped update', () => {
      const id = addStored(KEPT, 'RESTRICTED');
      return () => stoppedUpdate(id, { content: 'Willowmere gangplank' });
    }],
    ['a stopped enrichment', () => {
      const id = addStored(KEPT, 'excluded');
      return () => stoppedEnrichment(id);
    }],
    ...HELD_CASES.map(([name, text, source]): [string, () => () => void] => [
      `a new excluded memory ${name}`,
      () => () => addHeld({ ...text, tags: [...text.tags], cloudExcluded: true }, source()),
    ]),
  ];
  const rows = actions.flatMap(([name, prepare]) => ([503, 'reject'] as CloudAnswer[])
    .map((answer) => [name, answer, prepare] as const));

  it.each(rows)('%s leaves no quarantine item to send later (answer: %s)', async (_name, answer, prepare) => {
    const act = prepare();
    await startRecording();

    setAnswer(answer);
    act();
    await settle();
    expect(requests(QUARANTINE_PATH)).toHaveLength(0);
    expect(queuedKinds()).toEqual(['audit']);
    expectNoWord(ALL_WORDS);

    setAnswer(200);
    const retried = await retryQueue();
    expect(retried.succeeded).toBe(1);
    expect(requests(QUARANTINE_PATH)).toHaveLength(0);
    expectNoWord(ALL_WORDS);
  });
});

describe('text that may be sent', () => {
  it('sends one ordinary new memory that the scan holds, with its text and level', async () => {
    addHeld({ ...HELD_TEXT });
    await settle();

    expect(quarantineBodies()).toEqual([expect.objectContaining({
      original_title: HELD_TEXT.title,
      original_content: HELD_TEXT.content,
      sensitivity_level: 'PUBLIC',
      project: 'open',
      firewall_result: 'QUARANTINE',
    })]);
    expect(quarantineBodies()[0]).not.toHaveProperty('memories');
  });

  it('sends one ordinary new memory that is held for approval', async () => {
    addHeld({ ...APPROVAL_TEXT }, { type: 'agent', identifier: 'user-spawned>task-1' });
    await settle();

    expect(quarantineBodies()).toEqual([expect.objectContaining({
      original_content: APPROVAL_TEXT.content,
      sensitivity_level: 'PUBLIC',
    })]);
  });

  it('sends the level of the scan with a new memory when sensitive items are included', async () => {
    config.setCloudSyncControls({ excludeSensitive: false });
    addHeld({ title: 'Marblewick', content: 'Thornapple gangplank. Sort code 20-00-00.' });
    await settle();

    expect(quarantineBodies()).toEqual([expect.objectContaining({ sensitivity_level: 'CONFIDENTIAL' })]);
  });

  it('sends the text of the scan command', async () => {
    const { runScanArgv } = await import('../../cli/scan-command.js');
    jest.spyOn(console, 'log').mockImplementation(() => {});
    const before = process.env.CLAUDE_MEMORY_DB;
    process.env.CLAUDE_MEMORY_DB = databasePath();
    try {
      await runScanArgv([HELD_TEXT.content]);
    } finally {
      if (before === undefined) delete process.env.CLAUDE_MEMORY_DB;
      else process.env.CLAUDE_MEMORY_DB = before;
    }
    await settle();

    expect(quarantineBodies()).toEqual([expect.objectContaining({
      original_content: HELD_TEXT.content,
      sensitivity_level: 'PUBLIC',
    })]);
  });
});

describe('the gate', () => {
  const ORDINARY: QuarantineMemoryValues = { cloudExcluded: false, sensitivityLevel: 'PUBLIC', project: 'open' };
  const SETTINGS: CloudSyncControls = { projectMode: 'exclude', projects: ['hidden'], contentMode: 'full', excludeSensitive: true };
  const entry = (memories: QuarantineMemoryValues[] | undefined, level: string | null = 'PUBLIC'): QuarantineSyncEntry => ({
    original_content: 'Thornapple',
    source_type: 'cli',
    source_identifier: 'suite',
    reason: 'test',
    threat_indicators: [],
    anomaly_score: 0,
    firewall_result: 'QUARANTINE',
    project: 'open',
    sensitivity_level: level,
    memories,
  });

  // [name, values of one of two memories, level sent with sensitive items excluded, and with them included]
  const rows: Array<[string, Partial<QuarantineMemoryValues>, string | null, string | null]> = [
    ['both ordinary', {}, 'PUBLIC', 'PUBLIC'],
    ['INTERNAL', { sensitivityLevel: 'INTERNAL' }, 'INTERNAL', 'INTERNAL'],
    ['excluded from Cloud', { cloudExcluded: true }, null, null],
    ['in a filtered project', { project: 'hidden' }, null, null],
    ['PERSONAL', { sensitivityLevel: 'PERSONAL' }, null, 'PERSONAL'],
    ['CONFIDENTIAL', { sensitivityLevel: 'CONFIDENTIAL' }, null, 'CONFIDENTIAL'],
    ['RESTRICTED', { sensitivityLevel: 'RESTRICTED' }, null, 'RESTRICTED'],
    ['level missing', { sensitivityLevel: null }, null, 'CONFIDENTIAL'],
    ['level empty', { sensitivityLevel: ' ' }, null, 'CONFIDENTIAL'],
    ['level unknown', { sensitivityLevel: 'mauve' }, null, 'CONFIDENTIAL'],
    ['level in lower case', { sensitivityLevel: 'internal' }, 'INTERNAL', 'INTERNAL'],
    ['level with a dotless i', { sensitivityLevel: '\u0131nternal' }, null, 'CONFIDENTIAL'],
  ];

  it.each(rows)('lets the strictest of two memories decide: %s', (_name, values, withExcluded, withIncluded) => {
    const other = { ...ORDINARY, ...values };
    for (const memories of [[ORDINARY, other], [other, ORDINARY]]) {
      for (const [excludeSensitive, expected] of [[true, withExcluded], [false, withIncluded]] as const) {
        const payload = gate.prepareQuarantineSyncPayload(entry(memories), { ...SETTINGS, excludeSensitive });
        expect(payload === null ? null : payload.sensitivity_level).toBe(expected);
        if (payload) expect(payload).not.toHaveProperty('memories');
      }
    }
  });

  it('refuses an excluded memory and a filtered project in metadata mode too', () => {
    const settings: CloudSyncControls = { ...SETTINGS, contentMode: 'metadata', excludeSensitive: false };
    expect(gate.prepareQuarantineSyncPayload(entry([ORDINARY]), settings)).not.toBeNull();
    expect(gate.prepareQuarantineSyncPayload(entry([{ ...ORDINARY, cloudExcluded: true }]), settings)).toBeNull();
    expect(gate.prepareQuarantineSyncPayload(entry([{ ...ORDINARY, project: 'hidden' }]), settings)).toBeNull();
  });

  it.each([['missing', null], ['empty', ''], ['unknown', 'mauve']])('never reads a scan level that is %s as PUBLIC', (_name, level) => {
    expect(gate.prepareQuarantineSyncPayload(entry([], level), SETTINGS)).toBeNull();
    expect(gate.prepareQuarantineSyncPayload(entry([], level), { ...SETTINGS, excludeSensitive: false })?.sensitivity_level)
      .toBe('CONFIDENTIAL');
  });

  it('keeps the scan level when it is higher than the stored one', () => {
    const payload = gate.prepareQuarantineSyncPayload(entry([ORDINARY], 'RESTRICTED'), { ...SETTINGS, excludeSensitive: false });
    expect(payload?.sensitivity_level).toBe('RESTRICTED');
  });

  it('sends nothing when the caller did not say that the text may be sent', () => {
    expect(gate.prepareQuarantineSyncPayload(entry(undefined), { ...SETTINGS, excludeSensitive: false })).toBeNull();
  });

  it('sends nothing when the list has a gap', () => {
    const settings: CloudSyncControls = { ...SETTINGS, excludeSensitive: false };
    for (const memories of [new Array(1), Object.assign(new Array(2), { 1: ORDINARY })]) {
      expect(gate.prepareQuarantineSyncPayload(entry(memories as never), settings)).toBeNull();
    }
    expect(gate.prepareQuarantineSyncPayload(entry([ORDINARY]), settings)).not.toBeNull();
  });

  it.each([['null', null], ['undefined', undefined], ['a text', 'PUBLIC'], ['a number', 0]])(
    'sends nothing and throws nothing when an item of the list is %s',
    async (_name, item) => {
      config.setCloudSyncControls({ excludeSensitive: false });
      for (const memories of [[item], [ORDINARY, item]]) {
        expect(() => gate.syncQuarantineToCloud(entry(memories as never))).not.toThrow();
      }
      await settle();
      expect(sent).toEqual([]);
      expect(queuedKinds()).toEqual([]);

      gate.syncQuarantineToCloud(entry([ORDINARY]));
      await settle();
      expect(sent.map((request) => request.path)).toEqual([QUARANTINE_PATH]);
    },
  );
});

describe('a direct call of the pipeline', () => {
  const run = (option?: unknown) => pipeline.runDefencePipeline(
    HELD_TEXT.content, HELD_TEXT.title, freshSource(), undefined, 'open',
    option === undefined ? undefined : { quarantineSync: option as never },
  );
  const ordinary = { cloudExcluded: false, sensitivityLevel: 'PUBLIC', project: 'open' };
  const refused: Array<[string, unknown]> = [
    ['no option', undefined],
    ['null', null],
    ['true', true],
    ['a text', 'may be sent'],
    ['an empty object', {}],
    ['no list of memories', { mayBeSent: true }],
    ['a list that is no list', { mayBeSent: true, memories: { length: 0 } }],
    ['mayBeSent as a text', { mayBeSent: 'true', memories: [] }],
    ['a memory that is null', { mayBeSent: true, memories: [null] }],
    ['a memory without the exclusion', { mayBeSent: true, memories: [{ sensitivityLevel: 'PUBLIC', project: 'open' }] }],
    ['an exclusion that is a number', { mayBeSent: true, memories: [{ ...ordinary, cloudExcluded: 0 }] }],
    ['a level that is a number', { mayBeSent: true, memories: [{ ...ordinary, sensitivityLevel: 0 }] }],
    ['a project that is a list', { mayBeSent: true, memories: [{ ...ordinary, project: ['open'] }] }],
    ['one good and one bad memory', { mayBeSent: true, memories: [ordinary, {}] }],
    ['an option that cannot be read', { get mayBeSent() { throw new Error('unreadable'); } }],
    ['"do not send"', { mayBeSent: false }],
  ];

  it.each(refused)('sends its audit entry only: %s', async (_name, option) => {
    expect(run(option).firewall.result).toBe('QUARANTINE');
    await settle();
    expect(sent.map((request) => request.path)).toEqual([AUDIT_PATH]);
    expectNoWord(ALL_WORDS);
  });

  it('gives the verdict and the audit row of a call without the option when the option cannot be read', async () => {
    const withoutOption = run().firewall;
    await startRecording();
    const auditRows = () => (init.getDatabase().prepare('SELECT COUNT(*) AS n FROM defence_audit').get() as { n: number }).n;
    const before = auditRows();

    let result: ReturnType<typeof run> | undefined;
    expect(() => {
      result = pipeline.runDefencePipeline(HELD_TEXT.content, HELD_TEXT.title, freshSource(), undefined, 'open', {
        get quarantineSync(): never { throw new Error('unreadable'); },
      });
    }).not.toThrow();
    await settle();

    expect(result?.allowed).toBe(false);
    expect(result?.firewall).toEqual(withoutOption);
    expect(auditRows()).toBe(before + 1);
    expect(sent.map((request) => request.path)).toEqual([AUDIT_PATH]);
    expectNoWord(ALL_WORDS);
  });

  it('sends the text when the call says that it may be sent', async () => {
    expect(run({ mayBeSent: true, memories: [ordinary] }).firewall.result).toBe('QUARANTINE');
    await settle();
    expect(quarantineBodies()).toEqual([expect.objectContaining({ original_content: HELD_TEXT.content })]);
  });

  it('applies the stored values the call gives', async () => {
    run({ mayBeSent: true, memories: [ordinary, { ...ordinary, sensitivityLevel: 'RESTRICTED' }] });
    run({ mayBeSent: true, memories: [{ ...ordinary, cloudExcluded: true }] });
    await settle();
    expect(requests(QUARANTINE_PATH)).toHaveLength(0);
    expect(requests(AUDIT_PATH)).toHaveLength(2);
  });
});

describe('the hook save script', () => {
  let saveAutoExtractedMemory: (...values: unknown[]) => Promise<void>;

  // The script loads the built modules, so the feature gate of the build is switched on here.
  beforeAll(async () => {
    const builtGate = await import('../../../dist/license/gate.js' as string);
    jest.unstable_mockModule('../../../dist/license/gate.js', () => ({ ...builtGate, isFeatureEnabled: () => true }));
    ({ saveAutoExtractedMemory } = await import('../../../scripts/lib/save-memory.mjs' as string));
  });

  async function save(values: Record<string, unknown> = {}): Promise<void> {
    jest.spyOn(process.stderr, 'write').mockImplementation(() => true);
    (await import('../../../dist/cloud/config.js' as string)).clearCloudConfigCache();
    recordRequests();
    const memory = { ...HELD_TEXT, category: 'note', salience: 0.5, ...values };
    await saveAutoExtractedMemory(init.getDatabase(), memory, 'open', { source: 'stop-hook' });
    await settle();
    (await import('../../../dist/database/init.js' as string)).closeDatabase();
  }

  it('sends the text of a new memory that the scan holds', async () => {
    await save();

    expect(quarantineBodies()).toEqual([expect.objectContaining({
      original_content: HELD_TEXT.content,
      sensitivity_level: 'PUBLIC',
      project: 'open',
    })]);
    expect(queuedKinds()).toEqual([]);
    expect(rowsOf('quarantine')).toEqual([expect.objectContaining({ reviewed_by: 'shieldcortex:new-text' })]);
  });

  it('keeps the text of an ordinary one to send later when Cloud cannot be reached', async () => {
    setAnswer(503);
    await save();
    expect(queuedKinds().sort()).toEqual(['audit', 'quarantine']);

    setAnswer(200);
    sent.length = 0;
    expect((await retryQueue()).succeeded).toBe(2);
    expect(quarantineBodies()).toEqual([expect.objectContaining({ original_content: HELD_TEXT.content })]);
  });

  const excluded: Array<[unknown, CloudAnswer]> = [[true, 200], [1, 200], ['yes', 200], [true, 503], [true, 'reject']];
  it.each(excluded)('sends one audit entry and no text of an excluded one (cloudExcluded: %p, answer: %s)', async (cloudExcluded, answer) => {
    setAnswer(answer);
    await save({ cloudExcluded });

    expect(sent.map((request) => request.path)).toEqual([AUDIT_PATH]);
    expect(queuedKinds()).toEqual(answer === 200 ? [] : ['audit']);
    expectNoWord(ALL_WORDS);
    expect(rowsOf('quarantine')).toEqual([
      expect.objectContaining({ original_content: HELD_TEXT.content, status: 'pending', reviewed_by: null }),
    ]);

    setAnswer(200);
    expect((await retryQueue()).succeeded).toBe(answer === 200 ? 0 : 1);
    expect(requests(QUARANTINE_PATH)).toEqual([]);
    expectNoWord(ALL_WORDS);
  });
});
