import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { toast } from 'sonner';
import { gatedFetch } from '@/lib/auth';
import { buildExplainContent, MemoryFilesView } from '../MemoryFilesView';
import {
  EXCERPT_WITHHELD_NOTE,
  type MemoryFileScanRecord,
  type MemoryFileScanResponse,
} from '@/hooks/useMemoryFiles';

jest.mock('@/lib/auth', () => ({ gatedFetch: jest.fn(), readApiError: jest.fn() }));
jest.mock('sonner', () => ({ toast: { success: jest.fn(), warning: jest.fn(), error: jest.fn() } }));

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

function response(overrides: Partial<MemoryFileScanResponse>): MemoryFileScanResponse {
  return {
    success: true,
    scannedAt: '2026-12-09T10:00:00.000Z',
    summary: { total: 0, safe: 0, flagged: 0, critical: 0, high: 0, medium: 0 },
    quarantine: { created: 0, updated: 0, skippedSafe: 0, skippedReviewed: 0, items: [] },
    files: [],
    ...overrides,
  };
}

async function scanWith(body: MemoryFileScanResponse) {
  jest.mocked(gatedFetch).mockResolvedValue({ ok: true, json: async () => body } as Response);
  const client = new QueryClient({ defaultOptions: { mutations: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <MemoryFilesView />
    </QueryClientProvider>,
  );
  fireEvent.click(screen.getByRole('button', { name: /scan memory files/i }));
  await waitFor(() => expect(screen.getByText(/^Scanned /)).toBeInTheDocument());
}

// #1246 (Sol r4): an incomplete scan must not read as a pass, whatever the
// flagged count.
describe('MemoryFilesView coverage', () => {
  beforeEach(() => jest.clearAllMocks());

  it('zero flagged but an unreadable file: coverage warning, no "passed" toast', async () => {
    const reason = 'A memory file could not be read (permission denied or another filesystem error), so it was not scanned.';
    await scanWith(response({
      summary: { total: 1, safe: 1, flagged: 0, critical: 0, high: 0, medium: 0 },
      files: [record({ risk: 'SAFE' })],
      discovery: { truncated: false, incomplete: [reason] },
    }));
    expect(screen.getByRole('status')).toHaveTextContent('Memory scan did not cover every memory file');
    expect(screen.getByText(reason)).toBeInTheDocument();
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.warning).toHaveBeenCalledWith('Memory file scan incomplete: some memory was not scanned');
  });

  it('a truncated scan with no files: the limit is named and the empty state is not a green "none found"', async () => {
    await scanWith(response({ discovery: { truncated: true, incomplete: [] } }));
    expect(screen.getByRole('status')).toHaveTextContent('the rest were not scanned');
    expect(screen.queryByText('No memory files found.')).not.toBeInTheDocument();
    expect(screen.getByText(/No memory files were scanned/)).toBeInTheDocument();
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('flagged and incomplete: the flagged warning says some memory was not scanned', async () => {
    await scanWith(response({
      summary: { total: 1, safe: 0, flagged: 1, critical: 0, high: 1, medium: 0 },
      files: [record({ risk: 'HIGH', firewallResult: 'QUARANTINE' })],
      discovery: { truncated: true, incomplete: [] },
    }));
    expect(toast.warning).toHaveBeenCalledWith('1 memory file flagged; some memory was not scanned');
    expect(screen.getByRole('status')).toBeInTheDocument();
  });

  it('control: a complete scan still passes, with no coverage warning', async () => {
    await scanWith(response({ discovery: { truncated: false, incomplete: [] } }));
    expect(toast.success).toHaveBeenCalledWith('Memory file scan passed');
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
    expect(screen.getByText('No memory files found.')).toBeInTheDocument();
  });

  it('control: an older server that sends no discovery field reads as before', async () => {
    await scanWith(response({}));
    expect(toast.success).toHaveBeenCalledWith('Memory file scan passed');
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });
});
