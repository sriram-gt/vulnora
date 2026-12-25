import { useEffect, useMemo, useState } from "react";
import { api, AssessmentSummary, PagedFindings, remediationStateLabel } from "../api";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { RiskDistribution } from "../components/Distribution";
import FindingRow from "../components/FindingRow";
import PageHeader from "../components/PageHeader";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RISK_BANDS = ["critical", "high", "medium", "low", "minimal", "unassessed"];
const PAGE_SIZE = 20;

/** Cross-assessment findings list (Phase 8 Milestone 4), restyled
 * as a security-intelligence workspace (Phase 10 quality
 * correction): a PageHeader, a compact toolbar with the search
 * always visible and the grouped filters behind a toggle, the
 * server facet risk distribution as a flat section, and one flat
 * .vn-finding-row per canonical finding, separated by hairlines —
 * not a default HTML table and not a stack of cards. Filtering,
 * sorting and pagination all still happen server-side
 * (GET /api/findings); the browser only ever holds one page.
 * Severity is the vulnerability's severity, not proof it is
 * exploitable in this application. */
export default function Findings() {
  const [page, setPage] = useState<PagedFindings | null>(null);
  const [error, setError] = useState("");
  const [assessments, setAssessments] = useState<AssessmentSummary[] | null>(null);
  const [q, setQ] = useState("");
  const [qInput, setQInput] = useState("");
  const [sev, setSev] = useState("");
  const [band, setBand] = useState("");
  const [scanner, setScanner] = useState("");
  const [category, setCategory] = useState("");
  const [applicability, setApplicability] = useState("");
  const [reachability, setReachability] = useState("");
  const [remState, setRemState] = useState("");
  const [assessmentId, setAssessmentId] = useState("");
  const [sort, setSort] = useState("severity:asc");
  const [pageNum, setPageNum] = useState(1);
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [filtersOpen, setFiltersOpen] = useState(true);

  const [sortBy, sortDir] = sort.split(":") as [string, "asc" | "desc"];

  useEffect(() => {
    api.assessments().then(setAssessments).catch(() => setAssessments([]));
  }, []);

  const load = () => {
    setError("");
    api.findingsPage({
      q: q || undefined, severity: sev || undefined, risk_band: band || undefined,
      scanner: scanner || undefined, category: category || undefined,
      applicability: applicability || undefined, reachability: reachability || undefined,
      remediation_state: remState || undefined,
      assessment_id: assessmentId || undefined,
      sort_by: sortBy, sort_dir: sortDir, page: pageNum, page_size: PAGE_SIZE,
    }).then(setPage).catch((e) => setError(String(e)));
  };
  useEffect(() => { load(); },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [q, sev, band, scanner, category, applicability, reachability, remState, assessmentId, sort, pageNum]);

  function resetPage(fn: (v: string) => void) {
    return (v: string) => { fn(v); setPageNum(1); };
  }

  const items = page?.items ?? [];
  const scanners = useMemo(
    () => [...new Set(items.map((f) => f.source_scanner))].sort(), [items]);
  const categories = useMemo(
    () => [...new Set(items.map((f) => f.category))].sort(), [items]);

  return (
    <div className="vn-page">
      <PageHeader
        title="Findings"
        description={
          <>
            One row per canonical finding — findings for the same underlying issue are grouped, with
            every contributing scanner kept as evidence. Severity is the vulnerability&rsquo;s severity,
            not proof it is exploitable in this application; risk is the backend risk engine&rsquo;s
            separate assessment of practical risk.
          </>
        }
      />
      {error ? (
        <ErrorState message={error} onRetry={load} />
      ) : !page ? (
        <LoadingState label="Loading findings…" />
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-2">
            <form
              onSubmit={(e) => { e.preventDefault(); setQ(qInput); setPageNum(1); }}
              className="flex min-w-0 flex-1 gap-2"
            >
              <input
                type="search" value={qInput} onChange={(e) => setQInput(e.target.value)}
                placeholder="Search title, rule, asset, id…"
                aria-label="Search findings"
                className="vn-field min-w-0 flex-1"
              />
              <button type="submit" className="vn-btn vn-btn-primary">Search</button>
            </form>
            <button
              type="button"
              aria-expanded={filtersOpen}
              aria-controls="findings-filters"
              onClick={() => setFiltersOpen((v) => !v)}
              className="vn-btn vn-btn-ghost"
            >
              Filters {filtersOpen ? "▲" : "▼"}
            </button>
          </div>

          {filtersOpen && (
            <div id="findings-filters" className="mb-4 flex flex-wrap gap-2">
              <select value={sev} onChange={(e) => resetPage(setSev)(e.target.value)} className="vn-field" aria-label="Filter by severity">
                <option value="">All severities</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <select value={band} onChange={(e) => resetPage(setBand)(e.target.value)} className="vn-field" aria-label="Filter by risk band">
                <option value="">All risk bands</option>
                {RISK_BANDS.map((b) => <option key={b} value={b}>{b === "unassessed" ? "unassessed (no risk data)" : b}</option>)}
              </select>
              <select value={scanner} onChange={(e) => resetPage(setScanner)(e.target.value)} className="vn-field" aria-label="Filter by source scanner">
                <option value="">All sources</option>
                {scanners.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
              <select value={category} onChange={(e) => resetPage(setCategory)(e.target.value)} className="vn-field" aria-label="Filter by category">
                <option value="">All categories</option>
                {categories.map((c) => <option key={c} value={c}>{c}</option>)}
              </select>
              <select value={applicability} onChange={(e) => resetPage(setApplicability)(e.target.value)} className="vn-field" aria-label="Filter by applicability">
                <option value="">Any applicability</option>
                {["applicable", "not_applicable_in_config", "unknown"].map((a) => <option key={a} value={a}>{a}</option>)}
              </select>
              <select value={reachability} onChange={(e) => resetPage(setReachability)(e.target.value)} className="vn-field" aria-label="Filter by reachability">
                <option value="">Any reachability</option>
                {["proven", "unproven", "unreachable"].map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
              <select value={remState} onChange={(e) => resetPage(setRemState)(e.target.value)} className="vn-field" aria-label="Filter by remediation state">
                <option value="">Any remediation state</option>
                {["not_started", "in_progress", "completed", "dismissed", "reopened"].map((s) => <option key={s} value={s}>{remediationStateLabel(s)}</option>)}
              </select>
              <select value={assessmentId} onChange={(e) => resetPage(setAssessmentId)(e.target.value)} className="vn-field" aria-label="Filter by assessment">
                <option value="">All assessments</option>
                {(assessments ?? []).map((a) => <option key={a.id} value={a.id}>{a.project_name} · {a.id}</option>)}
              </select>
              <select value={sort} onChange={(e) => { setSort(e.target.value); setPageNum(1); }} className="vn-field" aria-label="Sort findings">
                <option value="severity:asc">Sort: severity (critical first)</option>
                <option value="severity:desc">Sort: severity (info first)</option>
                <option value="risk_score:desc">Sort: risk score (highest first)</option>
                <option value="risk_score:asc">Sort: risk score (lowest first)</option>
                <option value="risk_band:asc">Sort: risk band (critical first)</option>
                <option value="title:asc">Sort: title (A–Z)</option>
                <option value="title:desc">Sort: title (Z–A)</option>
                <option value="created_at:desc">Sort: newest first</option>
                <option value="created_at:asc">Sort: oldest first</option>
              </select>
            </div>
          )}

          <div className="vn-section mb-6">
            <RiskDistribution
              title="Risk distribution (this filter, all pages)"
              counts={page.by_risk_band}
              unassessed={page.by_risk_band.unassessed ?? 0}
              note={
                <>
                  <p className="mt-3 text-xs leading-relaxed text-ink-muted">
                    {page.total} canonical finding{page.total === 1 ? "" : "s"} match · by severity:{" "}
                    {SEVERITIES.map((s) => `${s} ${page.by_severity[s] ?? 0}`).join(" · ")}.
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-ink-muted">
                    Bands are the backend risk engine&rsquo;s (risk-model-v1); unassessed means the
                    assessment predates the risk engine, not that the finding is safe.
                  </p>
                </>
              }
            />
          </div>

          {items.length === 0 ? (
            <p className="mt-6 text-ink-muted">No findings match these filters.</p>
          ) : (
            <>
              <div className="border-b border-line">
                {items.map((f) => <FindingRow key={`${f.assessment_id}:${f.id}`} f={f}
                  expanded={!!expanded[f.id]}
                  onToggle={() => setExpanded((prev) => ({ ...prev, [f.id]: !prev[f.id] }))} />)}
              </div>
              <div className="mt-4 flex flex-wrap items-center gap-3 text-sm">
                <button type="button" disabled={pageNum <= 1} onClick={() => setPageNum(pageNum - 1)}
                  className="vn-btn vn-btn-ghost">← Previous</button>
                <span className="text-ink-muted">Page {page.page} of {Math.max(page.total_pages, 1)} · {page.total} finding{page.total === 1 ? "" : "s"}</span>
                <button type="button" disabled={pageNum >= page.total_pages} onClick={() => setPageNum(pageNum + 1)}
                  className="vn-btn vn-btn-ghost">Next →</button>
              </div>
            </>
          )}
        </>
      )}
    </div>
  );
}
