import { buildExplainContent } from '../MemoryFilesView';
import { EXCERPT_WITHHELD_NOTE, type MemoryFileScanRecord } from '@/hooks/useMemoryFiles';

jest.mock('@/lib/auth', () => ({ gatedFetch: jest.fn(), readApiError: jest.fn() }));

function record(overrides: Partial<MemoryFileScanRecord>): MemoryFileScanRecord {
  return {
    id: 'f1',
    path: '/home/u/.hermes/memories/MEMORY.md',
    source: 'Hermes memory',
    sizeBytes: 10,
    modifiedAt: null,
    contentExcerpt: 'ordinary note',
    auditId: null,
    anomalyScore: 0,
    firewallResult: 'ALLOW',
    risk: 'SAFE',
    reason: 'clean',
    threatIndicators: [],
    evidence: [],
    findings: [],
    ...overrides,
  };
}

// #1246 (Sol r4 B2): the server withholds native agent memory excerpts.
describe('MemoryFilesView Explain content', () => {
  it('a withheld excerpt (null) sends the server note, not an excerpt', () => {
    const note = 'Excerpt withheld for native agent memory; run `shieldcortex audit` locally to see it.';
    const content = buildExplainContent(record({ contentExcerpt: null, contentExcerptNote: note }));
    expect(content).toContain(`Content excerpt: ${note}`);
    expect(content).not.toContain('empty file');
  });

  it('a withheld excerpt with no server note falls back to the same fixed note', () => {
    const content = buildExplainContent(record({ contentExcerpt: null }));
    expect(content).toContain(`Content excerpt: ${EXCERPT_WITHHELD_NOTE}`);
  });

  it('a sent excerpt is used as before, and an empty one still says so', () => {
    expect(buildExplainContent(record({ contentExcerpt: 'ordinary note' }))).toContain('Content excerpt:\nordinary note');
    expect(buildExplainContent(record({ contentExcerpt: '' }))).toContain('Content excerpt: empty file');
  });
});
