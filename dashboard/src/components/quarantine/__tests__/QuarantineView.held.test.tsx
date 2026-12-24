import { render, screen, within } from '@testing-library/react';
import { QuarantineView } from '@/components/quarantine/QuarantineView';
import {
  useQuarantine,
  useApproveQuarantine,
  useRejectQuarantine,
  useBulkApproveQuarantine,
  useBulkRejectQuarantine,
  useReviewCopilotStatus,
  useAnnotateQuarantine,
  useAnnotatePendingQuarantine,
  type QuarantineItem,
} from '@/hooks/useDefence';

// A memory-file row the API marks as held says so in one plain line.
jest.mock('@/hooks/useDefence');
jest.mock('@/lib/store', () => ({ useDashboardStore: () => ({ projectFilter: null }) }));

const HELD_LINE =
  'Held from Cloud sync until its file is scanned again. If a new scan does not clear this, review the row to close it.';

function item(id: number, extra: Partial<QuarantineItem> = {}): QuarantineItem {
  return {
    id,
    title: `held note ${id}`,
    content: 'content',
    source_type: 'memory_file',
    source_identifier: `note-${id}.md`,
    reason: 'held',
    threat_indicators: '[]',
    anomaly_score: 0.5,
    status: 'pending',
    created_at: '2026-10-18T00:00:00Z',
    reviewed_at: null,
    reviewed_by: null,
    annotation: null,
    ...extra,
  };
}

function setup(items: QuarantineItem[]) {
  (useQuarantine as jest.Mock).mockReturnValue({
    data: { items, total: items.length },
    isLoading: false,
    isError: false,
    error: null,
    refetch: jest.fn(),
  });
  (useReviewCopilotStatus as jest.Mock).mockReturnValue({ data: undefined });
  for (const hook of [
    useApproveQuarantine,
    useBulkApproveQuarantine,
    useRejectQuarantine,
    useBulkRejectQuarantine,
    useAnnotateQuarantine,
    useAnnotatePendingQuarantine,
  ]) {
    (hook as jest.Mock).mockReturnValue({ mutate: jest.fn(), error: null, isPending: false });
  }
  render(<QuarantineView />);
}

const card = (id: number) => screen.getByText(`held note ${id}`).closest('.glass-card') as HTMLElement;

describe('QuarantineView rows held until the file is scanned again', () => {
  it('shows the line on the held row and on no other', () => {
    setup([item(1, { held_for_scan: true }), item(2), item(3, { source_type: 'cli' })]);
    expect(within(card(1)).getByText(HELD_LINE, { exact: true })).toBeInTheDocument();
    expect(screen.getAllByText(/Held from Cloud sync/)).toHaveLength(1);
  });

  it('shows no line when nothing is held', () => {
    setup([item(1), item(2)]);
    expect(screen.queryByText(/Held from Cloud sync/)).not.toBeInTheDocument();
  });

  it('adds no sync button', () => {
    setup([item(1, { held_for_scan: true })]);
    expect(screen.queryByRole('button', { name: /sync/i })).not.toBeInTheDocument();
  });
});
