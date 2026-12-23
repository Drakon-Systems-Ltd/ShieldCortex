import { render, screen } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { XRayOverview } from '@/components/xray/XRayOverview';

let tab = 'scanner';
jest.mock('next/navigation', () => ({
  usePathname: () => '/xray',
  useRouter: () => ({ replace: jest.fn(), push: jest.fn() }),
  useSearchParams: () => new URLSearchParams(`tab=${tab}`),
}));
jest.mock('@/components/MemoryWebSocketProvider', () => ({ useWebSocketEvent: () => undefined }));

function json(body: unknown) {
  return {
    ok: true,
    status: 200,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => body,
    text: async () => JSON.stringify(body),
  };
}

function renderScan(coverage?: unknown) {
  const base = {
    target: '/work/project', trustScore: 100, riskLevel: 'SAFE', filesScanned: 4,
    deepScan: false, scannedAt: '2026-01-01T00:00:00.000Z',
  };
  const entry = { ...base, id: 'h1', targetType: 'dir', findingCount: 0, result: { ...base, findings: [], coverage } };
  global.fetch = jest.fn(async (url: string) => {
    if (url.includes('/api/auth/session-token')) return json({ token: 't' });
    if (/\/api\/xray\/history\/h1/.test(url)) return json({ entry });
    if (/\/api\/xray\/history/.test(url)) return json({ entries: [entry] });
    return json({});
  }) as unknown as typeof fetch;
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><XRayOverview /></QueryClientProvider>);
}

describe.each(['scanner', 'history'])('a scan without findings on the %s tab', (name) => {
  beforeEach(() => { tab = name; });

  it('is not called clean when something was not scanned', async () => {
    renderScan({
      complete: false, skippedCount: 7, skippedFolders: 7,
      skipped: ['node_modules', 'dist', 'build', '.next', 'coverage', 'venv', '.cache'].map((path) => ({ path, reason: 'skipped-by-name' })),
    });
    expect(await screen.findByText(
      'No findings in the files that were scanned. 7 items were not scanned: node_modules, dist, build, .next, coverage and 2 more.',
    )).toBeInTheDocument();
    expect(screen.queryByText(/clean/i)).not.toBeInTheDocument();
  });

  it.each([['complete coverage', { complete: true, skippedCount: 0, skippedFolders: 0, skipped: [] }], ['no coverage field', undefined]])(
    'keeps its wording with %s', async (_label, coverage) => {
      renderScan(coverage);
      expect(await screen.findByText(/clean/i)).toBeInTheDocument();
    });
});
