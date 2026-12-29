'use client';

import { useState } from 'react';
import {
  useQuarantine,
  useApproveQuarantine,
  useRejectQuarantine,
  useBulkApproveQuarantine,
  useBulkRejectQuarantine,
  useReviewCopilotStatus,
  useAnnotateQuarantine,
  useAnnotatePendingQuarantine,
  QuarantineItem,
  QuarantineBulkApproveResult,
  ReviewAnnotation,
} from '@/hooks/useDefence';
import { useDashboardStore } from '@/lib/store';
import { AlertTriangle, Bot, Check, Loader2, Sparkles, Tags, Wand2, X, CheckSquare, Square, MinusSquare } from 'lucide-react';
import { CardError } from '@/components/ds/CardError';

function ConfirmationDialog({
  action,
  item,
  onConfirm,
  onCancel,
}: {
  action: 'approve' | 'reject';
  item: QuarantineItem;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const [input, setInput] = useState('');
  const isValid = input.trim().toLowerCase() === 'yes';
  const isMemoryFile = item.source_type === 'memory_file';

  return (
    <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
      <div className="bg-[var(--sc-surface)] border border-[var(--sc-border)] rounded-xl p-6 max-w-md w-full mx-4">
        <h3 className="text-sm font-semibold text-[var(--sc-text)] mb-2">
          {action === 'approve' ? 'Approve' : 'Reject'} quarantined item?
        </h3>
        <p className="text-xs text-[var(--sc-text-dim)] mb-1">
          <strong>{item.title || 'Untitled'}</strong>
        </p>
        <p className="text-xs text-[var(--sc-text-muted)] mb-4">
          {action === 'approve'
            ? isMemoryFile
              ? 'This will mark the memory-file finding as reviewed. The source file is not modified.'
              : 'This will try to approve the item. Approval is not guaranteed: if the item cannot be admitted, it is rejected instead.'
            : isMemoryFile
              ? 'This will dismiss the memory-file finding. The source file is not deleted or edited.'
              : 'This will permanently discard the memory.'}
        </p>

        <div className="mb-4">
          <label className="text-xs text-[var(--sc-text-dim)] block mb-1">
            Type <strong className="text-[var(--sc-text)]">YES</strong> to confirm:
          </label>
          <input
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            className="w-full bg-[var(--sc-surface-2)] border border-[var(--sc-border)] text-[var(--sc-text)] text-sm rounded-lg px-3 py-2 focus:ring-[var(--sc-ok)] focus:border-[var(--sc-ok)]"
            autoFocus
            onKeyDown={(e) => {
              if (e.key === 'Enter' && isValid) onConfirm();
              if (e.key === 'Escape') onCancel();
            }}
          />
        </div>

        <div className="flex gap-2 justify-end">
          <button
            onClick={onCancel}
            className="px-3 py-1.5 text-xs text-[var(--sc-text-dim)] hover:text-[var(--sc-text)] transition-colors"
          >
            Cancel
          </button>
          <button
            onClick={onConfirm}
            disabled={!isValid}
            className={`px-3 py-1.5 text-xs rounded-lg transition-colors ${
              isValid
                ? action === 'approve'
                  ? 'bg-[var(--sc-ok)] text-[var(--sc-text)] hover:bg-[var(--sc-ok)]'
                  : 'bg-[var(--sc-danger)] text-[var(--sc-text)] hover:bg-[var(--sc-danger)]'
                : 'bg-[var(--sc-surface-2)] text-[var(--sc-text-muted)] cursor-not-allowed'
            }`}
          >
            {action === 'approve' && isMemoryFile ? 'Mark reviewed' : action === 'approve' ? 'Approve' : 'Reject'}
          </button>
        </div>
      </div>
    </div>
  );
}

function actionTone(action: ReviewAnnotation['suggestedAction']): string {
  if (action === 'approve') return 'text-[var(--sc-ok)] bg-[var(--sc-ok)]/10 border-[var(--sc-ok)]/25';
  if (action === 'reject') return 'text-[var(--sc-danger)] bg-[var(--sc-danger)]/10 border-[var(--sc-danger)]/25';
  if (action === 'create_rule') return 'text-[var(--sc-amber)] bg-[var(--sc-amber)]/10 border-[var(--sc-amber)]/25';
  return 'text-[var(--sc-text-dim)] bg-[var(--sc-surface-interactive)] border-[var(--sc-border)]';
}

function categoryLabel(category: string): string {
  return category.replace(/_/g, ' ');
}

function LocalAiQuarantineAnnotation({ annotation }: { annotation: ReviewAnnotation }) {
  return (
    <div className="mb-3 rounded-lg border border-[var(--sc-border)] bg-[var(--sc-surface-2)]/70 p-3">
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--sc-ok)]">
          <Bot size={12} /> Local AI Explainer
        </span>
        <span className="rounded border border-[var(--sc-border)] px-2 py-0.5 text-xs text-[var(--sc-text-dim)]">
          {categoryLabel(annotation.category)}
        </span>
        <span className={`rounded border px-2 py-0.5 text-xs ${actionTone(annotation.suggestedAction)}`}>
          {annotation.suggestedAction.replace(/_/g, ' ')}
        </span>
        <span className="text-xs text-[var(--sc-text-muted)]">
          {Math.round(annotation.confidence * 100)}% confidence
        </span>
        {annotation.similarGroupKey && (
          <span className="inline-flex items-center gap-1 text-xs text-[var(--sc-text-muted)]">
            <Tags size={11} /> {annotation.similarGroupKey}
          </span>
        )}
      </div>
      <p className="mt-2 text-xs leading-5 text-[var(--sc-text)]">{annotation.summary}</p>
      <p className="mt-1 text-xs leading-5 text-[var(--sc-text-dim)]">{annotation.reasoning}</p>
      {annotation.evidence.length > 0 && (
        <div className="mt-2 space-y-1.5">
          {annotation.evidence.map((entry, index) => (
            <div key={`${entry.snippet}-${index}`} className="rounded border border-[var(--sc-border)] bg-[var(--sc-surface)] px-2 py-1.5">
              <div className="text-xs text-[var(--sc-text-muted)]">{entry.reason}</div>
              <div className="mt-0.5 text-xs text-[var(--sc-text)] break-words">&quot;{entry.snippet}&quot;</div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

/** The items of a bulk approval that were stored as excluded from Cloud; empty when there are none. */
function describeExcludedItems(items: QuarantineBulkApproveResult['items'] = []): string {
  const excluded = items.filter(i => i.cloudExcluded);
  if (excluded.length === 0) return '';
  const unknown = excluded.filter(i => i.levelUnknown).length;
  return (excluded.length === 1
    ? '1 approved item was stored as excluded from Cloud. You can include it again.'
    : `${excluded.length} approved items were stored as excluded from Cloud. You can include them again.`)
    + (unknown > 0 ? ` The original sensitivity level of ${unknown} is not known.` : '');
}

export function QuarantineView() {
  const { projectFilter } = useDashboardStore();
  const [statusFilter, setStatusFilter] = useState<string>('pending');
  const { data, isLoading, isError, error, refetch } = useQuarantine(statusFilter, 100, projectFilter || undefined);
  const { data: copilotStatus } = useReviewCopilotStatus();
  const approveMutation = useApproveQuarantine();
  const rejectMutation = useRejectQuarantine();
  const bulkApproveMutation = useBulkApproveQuarantine();
  const bulkRejectMutation = useBulkRejectQuarantine();
  const annotateMutation = useAnnotateQuarantine();
  const annotatePendingMutation = useAnnotatePendingQuarantine();

  const [confirmAction, setConfirmAction] = useState<{
    action: 'approve' | 'reject';
    item: QuarantineItem;
  } | null>(null);
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [bulkConfirm, setBulkConfirm] = useState<'approve' | 'reject' | null>(null);
  const [approvalNotice, setApprovalNotice] = useState<{ text: string; refused: boolean } | null>(null);
  const mutationError =
    (approveMutation.error as Error | null)?.message ||
    (rejectMutation.error as Error | null)?.message ||
    (bulkApproveMutation.error as Error | null)?.message ||
    (bulkRejectMutation.error as Error | null)?.message ||
    (annotateMutation.error as Error | null)?.message ||
    (annotatePendingMutation.error as Error | null)?.message ||
    null;

  const items = data?.items ?? [];
  const pendingItems = items.filter(i => i.status === 'pending');
  const annotatedItems = items.filter(i => i.annotation);
  const needsAiReviewItems = pendingItems.filter(i => !i.annotation);
  // #831: count, dialog copy and submitted ids come from the selected rows that are
  // still pending, so ids that left the list (refresh or a single review) never count.
  // Keep the order the rows were selected in: the server approves in the order it is
  // sent, and under the memory write rate limit that order decides which items get in.
  const pendingById = new Map(pendingItems.map(i => [i.id, i] as const));
  const selectedItems = Array.from(selectedIds).flatMap(id => {
    const pending = pendingById.get(id);
    return pending ? [pending] : [];
  });
  const selectedCount = selectedItems.length;
  const selectedMemoryFileCount = selectedItems.filter(i => i.source_type === 'memory_file').length;
  const annotationGroups = (() => {
    const groups = new Map<string, number>();
    for (const item of annotatedItems) {
      const key = item.annotation?.similarGroupKey;
      if (!key) continue;
      groups.set(key, (groups.get(key) ?? 0) + 1);
    }
    return [...groups.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  })();
  const allSelected = pendingItems.length > 0 && pendingItems.every(i => selectedIds.has(i.id));
  const someSelected = selectedCount > 0;
  const copilotBusy = annotateMutation.isPending || annotatePendingMutation.isPending;
  const canAnnotate = Boolean(copilotStatus?.enabled && copilotStatus.featureEnabled && copilotStatus.modelCached);

  const toggleSelect = (id: number) => {
    setSelectedIds(prev => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (allSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(pendingItems.map(i => i.id)));
    }
  };

  const handleConfirm = () => {
    if (!confirmAction) return;
    if (confirmAction.action === 'approve') {
      const id = confirmAction.item.id;
      setApprovalNotice(null);
      approveMutation.mutate(id, {
        // #824: the re-scan can refuse an approval; the item then ends rejected.
        onSuccess: (result) => {
          if (result.status !== 'approved') {
            setApprovalNotice({ text: `Item #${id} was not approved${result.reason ? `: ${result.reason}` : ''}. It is now ${result.status}.`, refused: true });
          } else if (result.notice) {
            setApprovalNotice({ text: `Item #${id} was approved. ${result.notice}`, refused: false });
          }
        },
      });
    } else {
      rejectMutation.mutate({ id: confirmAction.item.id });
    }
    setConfirmAction(null);
  };

  const handleBulkConfirm = () => {
    if (!bulkConfirm || selectedCount === 0) return;
    const ids = selectedItems.map(i => i.id);
    if (bulkConfirm === 'approve') {
      setApprovalNotice(null);
      bulkApproveMutation.mutate(ids, {
        // #824: report refused items instead of dropping them silently. Not every
        // refusal comes from a re-scan (BLOCK rows, rate limits), so don't claim one (#828).
        onSuccess: (result) => {
          const refused = result.rejected ?? 0;
          const refusal = refused > 0
            ? `${refused} of ${ids.length} selected item${ids.length !== 1 ? 's' : ''} ${refused === 1 ? 'was' : 'were'} not approved: ${refused === 1 ? 'it' : 'they'} could not be admitted. ${refused === 1 ? 'It is' : 'They are'} now rejected, not added to memory.`
            : '';
          const text = [refusal, describeExcludedItems(result.items)].filter(Boolean).join(' ');
          if (text) setApprovalNotice({ text, refused: refused > 0 });
        },
      });
    } else {
      bulkRejectMutation.mutate(ids);
    }
    setSelectedIds(new Set());
    setBulkConfirm(null);
  };

  const handleAnnotatePending = () => {
    annotatePendingMutation.mutate({
      limit: Math.min(Math.max(needsAiReviewItems.length, 1), 100),
      project: projectFilter || undefined,
    });
  };

  return (
    <div className="space-y-6">
      {/* Confirmation dialog */}
      {confirmAction && (
        <ConfirmationDialog
          action={confirmAction.action}
          item={confirmAction.item}
          onConfirm={handleConfirm}
          onCancel={() => setConfirmAction(null)}
        />
      )}

      {/* Bulk confirmation dialog */}
      {bulkConfirm && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center z-50">
          <div className="bg-[var(--sc-surface)] border border-[var(--sc-border)] rounded-xl p-6 max-w-md w-full mx-4">
            <h3 className="text-sm font-semibold text-[var(--sc-text)] mb-2">
              {bulkConfirm === 'approve' ? 'Approve' : 'Reject'} {selectedCount} item{selectedCount !== 1 ? 's' : ''}?
            </h3>
            <p className="text-xs text-[var(--sc-text-dim)] mb-4">
              {bulkConfirm === 'approve'
                ? selectedMemoryFileCount > 0
                  ? selectedMemoryFileCount === selectedCount
                    ? 'Memory-file findings will be marked reviewed without editing files.'
                    : 'Memory-file findings will be marked reviewed without editing files. The other selected items will be tried for approval; any that cannot be admitted are rejected instead.'
                  : 'This will try to approve all selected items. Approval is not guaranteed: any that cannot be admitted are rejected instead.'
                : selectedMemoryFileCount > 0
                  ? selectedMemoryFileCount === selectedCount
                    ? 'Memory-file findings will be dismissed without editing files.'
                    : 'Memory-file findings will be dismissed without editing files. Other selected memories will be discarded.'
                  : 'This will permanently discard all selected memories.'}
            </p>
            <div className="flex gap-2 justify-end">
              <button
                onClick={() => setBulkConfirm(null)}
                className="px-3 py-1.5 text-xs text-[var(--sc-text-dim)] hover:text-[var(--sc-text)] transition-colors"
              >
                Cancel
              </button>
              <button
                onClick={handleBulkConfirm}
                className={`px-3 py-1.5 text-xs rounded-lg transition-colors ${
                  bulkConfirm === 'approve'
                    ? 'bg-[var(--sc-ok)] text-[var(--sc-text)] hover:bg-[var(--sc-ok)]'
                    : 'bg-[var(--sc-danger)] text-[var(--sc-text)] hover:bg-[var(--sc-danger)]'
                }`}
              >
                {bulkConfirm === 'approve' ? 'Approve' : 'Reject'} {selectedCount} item{selectedCount !== 1 ? 's' : ''}
              </button>
            </div>
          </div>
        </div>
      )}

      <div className="glass-card p-5">
        <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="flex items-center gap-2 text-sm font-semibold text-[var(--sc-text)]">
                <Sparkles size={16} className="text-[var(--sc-ok)]" />
                Local AI Explainer
              </h3>
              <span className={`rounded border px-2 py-0.5 text-xs ${
                copilotStatus?.enabled
                  ? 'border-[var(--sc-ok)]/25 bg-[var(--sc-ok)]/10 text-[var(--sc-ok)]'
                  : 'border-[var(--sc-border)] bg-[var(--sc-surface-interactive)] text-[var(--sc-text-muted)]'
              }`}>
                {copilotStatus?.enabled ? 'enabled' : 'disabled'}
              </span>
              <span className={`rounded border px-2 py-0.5 text-xs ${
                copilotStatus?.modelCached
                  ? 'border-[var(--sc-ok)]/25 bg-[var(--sc-ok)]/10 text-[var(--sc-ok)]'
                  : 'border-[var(--sc-border)] bg-[var(--sc-surface-interactive)] text-[var(--sc-text-muted)]'
              }`}>
                {copilotStatus?.modelCached ? 'model cached' : 'model not cached'}
              </span>
            </div>
            <div className="mt-2 text-xs leading-5 text-[var(--sc-text-dim)]">
              {!copilotStatus?.enabled
                ? 'Enable from the CLI first: shieldcortex review-copilot enable'
                : !copilotStatus.modelCached
                  ? 'Download the local model first: shieldcortex review-copilot download-model'
                  : 'Explain unreviewed quarantine items locally; approve and reject decisions stay manual.'}
            </div>
            <div className="mt-2 flex flex-wrap gap-2 text-xs text-[var(--sc-text-muted)]">
              <span className={needsAiReviewItems.length > 0 ? 'text-[var(--sc-amber)]' : ''}>
                {needsAiReviewItems.length} need explanation
              </span>
              <span>{annotatedItems.length} explained in this view</span>
              {annotationGroups.map(([key, count]) => (
                <span key={key} className="inline-flex items-center gap-1">
                  <Tags size={11} /> {key}: {count}
                </span>
              ))}
            </div>
          </div>
          <div className="flex flex-wrap gap-2">
            <button
              onClick={handleAnnotatePending}
              disabled={!canAnnotate || copilotBusy || needsAiReviewItems.length === 0}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[var(--sc-ok)]/10 px-3 py-1.5 text-xs font-semibold text-[var(--sc-ok)] transition-colors hover:bg-[var(--sc-ok)]/20 disabled:pointer-events-none disabled:opacity-45"
            >
              {annotatePendingMutation.isPending ? <Loader2 size={13} className="animate-spin" /> : <Wand2 size={13} />}
              Explain all
            </button>
          </div>
        </div>
      </div>

      {/* Filters and bulk actions */}
      <div className="glass-card p-5">
        <div className="flex items-center justify-between">
          <div className="flex gap-1 bg-[var(--sc-surface-2)] rounded-lg p-0.5">
            {['pending', 'approved', 'rejected'].map((status) => (
              <button
                key={status}
                onClick={() => { setStatusFilter(status); setSelectedIds(new Set()); }}
                className={`px-3 py-1 text-xs rounded-md transition-colors capitalize ${
                  statusFilter === status ? 'bg-[var(--sc-ok)] text-[var(--sc-text)]' : 'text-[var(--sc-text-dim)] hover:text-[var(--sc-text)]'
                }`}
              >
                {status}
              </button>
            ))}
          </div>
        </div>

        {/* Bulk action bar */}
        {statusFilter === 'pending' && pendingItems.length > 0 && (
          <div className="flex items-center gap-3 mt-3">
            <button
              onClick={toggleSelectAll}
              className="flex items-center gap-1.5 text-xs text-[var(--sc-text-dim)] hover:text-[var(--sc-text)] transition-colors"
            >
              {allSelected ? <CheckSquare size={14} className="text-[var(--sc-ok)]" /> : someSelected ? <MinusSquare size={14} className="text-[var(--sc-ok)]" /> : <Square size={14} />}
              {allSelected ? 'Deselect all' : 'Select all'}
            </button>
            {someSelected && (
              <>
                <span className="text-xs text-[var(--sc-text-muted)]">{selectedCount} selected</span>
                <button
                  onClick={() => setBulkConfirm('approve')}
                  className="flex items-center gap-1 px-2.5 py-1 text-xs bg-[var(--sc-ok)]/10 text-[var(--sc-ok)] rounded-lg hover:bg-[var(--sc-ok)]/20 transition-colors"
                >
                  <Check size={12} /> Approve
                </button>
                <button
                  onClick={() => setBulkConfirm('reject')}
                  className="flex items-center gap-1 px-2.5 py-1 text-xs bg-[var(--sc-danger)]/10 text-[var(--sc-danger)] rounded-lg hover:bg-[var(--sc-danger)]/20 transition-colors"
                >
                  <X size={12} /> Reject
                </button>
              </>
            )}
          </div>
        )}
      </div>

      {mutationError && (
        <div className="glass-card p-5 border-[var(--sc-danger)]/30 bg-[var(--sc-danger)]/10 text-sm text-[var(--sc-danger)]">
          {mutationError}
        </div>
      )}

      {approvalNotice && (
        <div role="status" className={`glass-card p-5 text-sm ${approvalNotice.refused ? 'border-[var(--sc-warn)]/30 bg-[var(--sc-warn)]/10 text-[var(--sc-warn)]' : 'text-[var(--sc-text)]'}`}>
          {approvalNotice.text}
        </div>
      )}

      {/* Items */}
      <div>
        {isError ? (
          <CardError
            message={`Failed to load quarantine: ${error instanceof Error ? error.message : 'fetch failed'}`}
            onRetry={() => refetch()}
          />
        ) : isLoading ? (
          <div className="glass-card p-5 flex items-center justify-center h-32">
            <div className="text-xs text-[var(--sc-text-muted)] animate-pulse">Loading quarantine items...</div>
          </div>
        ) : items.length === 0 ? (
          <div className="glass-card p-5 flex flex-col items-center justify-center h-32 text-[var(--sc-text-muted)]">
            <AlertTriangle size={24} className="mb-2 text-[var(--sc-text-muted)]" />
            <span className="text-xs">No {statusFilter} items</span>
          </div>
        ) : (
          <div className="space-y-3">
            {items.map((item) => {
              const indicators = (() => {
                try { return JSON.parse(item.threat_indicators); } catch { return []; }
              })();
              const isMemoryFile = item.source_type === 'memory_file';

              return (
                <div
                  key={item.id}
                  className={`glass-card p-5 ${
                    selectedIds.has(item.id)
                      ? 'border-[var(--sc-ok)]/50'
                      : item.status === 'pending' && !item.annotation
                        ? 'border-[var(--sc-amber)]/35'
                        : ''
                  }`}
                >
                  <div className="flex items-start justify-between mb-2">
                    <div className="flex items-start gap-2.5">
                      {item.status === 'pending' && (
                        <button
                          onClick={() => toggleSelect(item.id)}
                          className="mt-0.5 text-[var(--sc-text-muted)] hover:text-[var(--sc-ok)] transition-colors shrink-0"
                        >
                          {selectedIds.has(item.id) ? <CheckSquare size={14} className="text-[var(--sc-ok)]" /> : <Square size={14} />}
                        </button>
                      )}
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <h4 className="text-sm font-medium text-[var(--sc-text)]">
                            {item.title || 'Untitled'}
                          </h4>
                          {item.status === 'pending' && !item.annotation && (
                            <span className="inline-flex items-center gap-1 rounded border border-[var(--sc-amber)]/25 bg-[var(--sc-amber)]/10 px-2 py-0.5 text-xs font-semibold text-[var(--sc-amber)]">
                              <Bot size={10} /> Needs explanation
                            </span>
                          )}
                        </div>
                        <div className="text-xs text-[var(--sc-text-muted)] mt-0.5">
                          {item.source_type} &middot; {new Date(item.created_at).toLocaleString()}
                          {item.anomaly_score > 0 && (
                            <span className={`ml-2 ${item.anomaly_score > 0.5 ? 'text-[var(--sc-danger)]' : 'text-[var(--sc-amber)]'}`}>
                              Anomaly: {item.anomaly_score.toFixed(2)}
                            </span>
                          )}
                        </div>
                        {isMemoryFile && (
                          <div className="mt-1 break-all font-mono text-xs text-[var(--sc-text-muted)]">
                            {item.source_identifier}
                          </div>
                        )}
                        {item.held_for_scan && (
                          <div className="mt-1 text-xs text-[var(--sc-text-dim)]">
                            Held from Cloud sync until its file is scanned again. If a new scan does not clear this, review the row to close it.
                          </div>
                        )}
                      </div>
                    </div>
                    <span className="text-xs text-[var(--sc-danger)] bg-[var(--sc-danger)]/10 px-2 py-0.5 rounded">
                      {item.reason?.slice(0, 50) || 'Threat detected'}
                    </span>
                  </div>

                  {/* Content preview */}
                  <div className="bg-[var(--sc-surface-2)] rounded-lg p-3 mb-3 text-xs text-[var(--sc-text)] whitespace-pre-wrap break-words">
                    {item.content?.slice(0, 500) || 'No content'}
                  </div>

                  {/* Threat indicators */}
                  {indicators.length > 0 && (
                    <div className="flex gap-1 mb-3 flex-wrap">
                      {indicators.map((ind: string, i: number) => (
                        <span key={i} className="text-xs text-[var(--sc-amber)] bg-[var(--sc-amber)]/10 px-1.5 py-0.5 rounded">
                          {ind}
                        </span>
                      ))}
                    </div>
                  )}

                  {item.annotation && <LocalAiQuarantineAnnotation annotation={item.annotation} />}

                  {/* Actions (only for pending) */}
                  {item.status === 'pending' && (
                    <div className="flex flex-wrap gap-2">
                      <button
                        onClick={() => annotateMutation.mutate(item.id)}
                        disabled={!canAnnotate || annotateMutation.isPending || annotatePendingMutation.isPending}
                        className="flex items-center gap-1 px-3 py-1.5 text-xs bg-[var(--sc-surface-2)] text-[var(--sc-text-dim)] border border-[var(--sc-border)] rounded-lg hover:text-[var(--sc-ok)] transition-colors disabled:pointer-events-none disabled:opacity-45"
                      >
                        {annotateMutation.isPending ? <Loader2 size={12} className="animate-spin" /> : <Wand2 size={12} />}
                        {item.annotation ? 'Re-explain' : 'Explain'}
                      </button>
                      <button
                        onClick={() => setConfirmAction({ action: 'approve', item })}
                        disabled={approveMutation.isPending || bulkApproveMutation.isPending}
                        className="flex items-center gap-1 px-3 py-1.5 text-xs bg-[var(--sc-ok)]/10 text-[var(--sc-ok)] rounded-lg hover:bg-[var(--sc-ok)]/20 transition-colors"
                      >
                        <Check size={12} /> {isMemoryFile ? 'Mark reviewed' : 'Approve'}
                      </button>
                      <button
                        onClick={() => setConfirmAction({ action: 'reject', item })}
                        disabled={rejectMutation.isPending || bulkRejectMutation.isPending}
                        className="flex items-center gap-1 px-3 py-1.5 text-xs bg-[var(--sc-danger)]/10 text-[var(--sc-danger)] rounded-lg hover:bg-[var(--sc-danger)]/20 transition-colors"
                      >
                        <X size={12} /> Reject
                      </button>
                    </div>
                  )}

                  {/* Review info (for reviewed items) */}
                  {item.reviewed_at && (
                    <div className="text-xs text-[var(--sc-text-muted)]">
                      {item.status === 'approved' ? 'Approved' : 'Rejected'} by {item.reviewed_by} at {new Date(item.reviewed_at).toLocaleString()}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
