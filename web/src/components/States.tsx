/** Shared loading / empty / error states (Phase 8 Milestone 2,
 * restyled Milestones 8–9 with the design tokens).
 * Every page renders one of these instead of a blank screen or a
 * guessed number: an empty state says what is missing and what to
 * do next; an error state shows the backend's own message and offers
 * a retry. Nothing here invents data. */
export function LoadingState({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 py-6 text-ink-muted" role="status">
      <span className="inline-block h-3.5 w-3.5 animate-pulse rounded-full bg-primary/70 align-middle" aria-hidden="true" />
      <span className="text-sm">{label}</span>
    </div>
  );
}

export function EmptyState({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className="border-t border-line pt-4">
      <p className="font-semibold text-ink">{title}</p>
      {children && <div className="mt-1 text-sm text-ink-muted">{children}</div>}
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="vn-banner-danger" role="alert">
      <p className="font-semibold text-danger">Could not load data</p>
      <p className="mt-1 text-sm break-words text-ink-body">{message}</p>
      <p className="mt-2 text-xs text-ink-muted">Is the backend running on 127.0.0.1:8000? Start it with <code className="vn-code">PYTHONPATH=cli .venv/bin/python -m vulnora_cli serve</code>.</p>
      {onRetry && (
        <button onClick={onRetry} className="vn-btn vn-btn-primary mt-3">
          Retry
        </button>
      )}
    </div>
  );
}
