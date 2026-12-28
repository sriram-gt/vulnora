import "../styles/repository.css";
import { useEffect, useMemo, useRef, useState } from "react";
import { api, AssessmentSummary, PagedFindings, remediationStateLabel } from "../api";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import { RiskDistribution } from "../components/Distribution";
import FindingRow from "../components/FindingRow";
import PageHeader from "../components/PageHeader";

const SEVERITIES = ["critical", "high", "medium", "low", "info"];
const RISK_BANDS = ["critical", "high", "medium", "low", "minimal", "unassessed"];
const PAGE_SIZE = 20;

/** Search and filters apply server-side; the browser holds one page. */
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
  const [filtersOpen, setFiltersOpen] = useState(() => !window.matchMedia?.("(max-width: 40rem)").matches);

  const [sortBy, sortDir] = sort.split(":") as [string, "asc" | "desc"];

  useEffect(() => {
    api.assessments().then(setAssessments).catch(() => setAssessments([]));
  }, []);

  const request = useRef(0);
  const load = () => {
    const current = ++request.current;
    setError("");
    api.findingsPage({
      q: q || undefined, severity: sev || undefined, risk_band: band || undefined,
      scanner: scanner || undefined, category: category || undefined,
      applicability: applicability || undefined, reachability: reachability || undefined,
      remediation_state: remState || undefined,
      assessment_id: assessmentId || undefined,
      sort_by: sortBy, sort_dir: sortDir, page: pageNum, page_size: PAGE_SIZE,
    }).then((result) => { if (current === request.current) setPage(result); })
      .catch((e) => { if (current === request.current) setError(String(e)); });
  };
  useEffect(() => { load(); return () => { request.current++; }; },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [q, sev, band, scanner, category, applicability, reachability, remState, assessmentId, sort, pageNum]);

  function resetPage(fn: (v: string) => void) {
    return (v: string) => { fn(v); setPageNum(1); };
  }

  const filterCount = [sev, band, scanner, category, applicability, reachability, remState, assessmentId].filter(Boolean).length;
  const canClear = filterCount > 0 || !!q || !!qInput;
  function clearCriteria() {
    setQ("");
    setQInput("");
    setSev("");
    setBand("");
    setScanner("");
    setCategory("");
    setApplicability("");
    setReachability("");
    setRemState("");
    setAssessmentId("");
    setPageNum(1);
  }
  const items = page?.items ?? [];
  const scanners = useMemo(
    () => [...new Set([...items.map((f) => f.source_scanner), ...(scanner ? [scanner] : [])])].sort(), [items, scanner]);
  const categories = useMemo(
    () => [...new Set([...items.map((f) => f.category), ...(category ? [category] : [])])].sort(), [items, category]);

  return (
    <div className="vn-page repo-workspace">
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
          <section className="repo-query" aria-label="Find and filter results">
            <div className="repo-search-toolbar">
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
                Filters{filterCount ? ` (${filterCount})` : ""} {filtersOpen ? "▲" : "▼"}
              </button>
              {canClear && <button type="button" className="vn-btn vn-btn-ghost" onClick={clearCriteria}>Clear search and filters</button>}
            </div>

            {filtersOpen && (
              <div id="findings-filters" className="repo-filter-grid">
                <label className="repo-control">Severity
                  <select value={sev} onChange={(e) => resetPage(setSev)(e.target.value)} className="vn-field" aria-label="Filter by severity">
                    <option value="">All severities</option>
                    {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </label>
                <label className="repo-control">Risk band
                  <select value={band} onChange={(e) => resetPage(setBand)(e.target.value)} className="vn-field" aria-label="Filter by risk band">
                    <option value="">All risk bands</option>
                    {RISK_BANDS.map((b) => <option key={b} value={b}>{b === "unassessed" ? "unassessed (no risk data)" : b}</option>)}
                  </select>
                </label>
                <label className="repo-control">Source scanner
                  <select value={scanner} onChange={(e) => resetPage(setScanner)(e.target.value)} className="vn-field" aria-label="Filter by source scanner">
                    <option value="">All sources</option>
                    {scanners.map((s) => <option key={s} value={s}>{s}</option>)}
                  </select>
                </label>
                <label className="repo-control">Category
                  <select value={category} onChange={(e) => resetPage(setCategory)(e.target.value)} className="vn-field" aria-label="Filter by category">
                    <option value="">All categories</option>
                    {categories.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </label>
                <label className="repo-control">Applicability
                  <select value={applicability} onChange={(e) => resetPage(setApplicability)(e.target.value)} className="vn-field" aria-label="Filter by applicability">
                    <option value="">Any applicability</option>
                    {["applicable", "not_applicable_in_config", "unknown"].map((a) => <option key={a} value={a}>{a}</option>)}
                  </select>
                </label>
                <label className="repo-control">Reachability
                  <select value={reachability} onChange={(e) => resetPage(setReachability)(e.target.value)} className="vn-field" aria-label="Filter by reachability">
                    <option value="">Any reachability</option>
                    {["proven", "unproven", "unreachable"].map((r) => <option key={r} value={r}>{r}</option>)}
                  </select>
                </label>
                <label className="repo-control">Remediation
                  <select value={remState} onChange={(e) => resetPage(setRemState)(e.target.value)} className="vn-field" aria-label="Filter by remediation state">
                    <option value="">Any remediation state</option>
                    {["not_started", "in_progress", "completed", "dismissed", "reopened"].map((s) => <option key={s} value={s}>{remediationStateLabel(s)}</option>)}
                  </select>
                </label>
                <label className="repo-control">Assessment
                  <select value={assessmentId} onChange={(e) => resetPage(setAssessmentId)(e.target.value)} className="vn-field" aria-label="Filter by assessment">
                    <option value="">All assessments</option>
                    {(assessments ?? []).map((a) => <option key={a.id} value={a.id}>{a.project_name} · {a.id}</option>)}
                  </select>
                </label>
                <label className="repo-control">Sort by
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
                </label>
              </div>
            )}
          </section>
          <div className="repo-distribution">
            <RiskDistribution
              title="Risk distribution (this filter, all pages)"
              counts={page.by_risk_band}
              unassessed={page.by_risk_band.unassessed ?? 0}
              note={
                <>
                  <p className="mt-3 text-xs leading-relaxed text-ink-muted" role="status" aria-atomic="true">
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
            <EmptyState title="No findings match these filters.">
              <p>{canClear ? "Clear the search and filters above to see all stored findings." : "New findings appear here after a repository assessment records them."}</p>
            </EmptyState>
          ) : (
            <>
              <div className="border-b border-line">
                {items.map((f) => <FindingRow key={`${f.assessment_id}:${f.id}`} f={f}
                  expanded={!!expanded[`${f.assessment_id}:${f.id}`]}
                  onToggle={() => setExpanded((prev) => ({ ...prev, [`${f.assessment_id}:${f.id}`]: !prev[`${f.assessment_id}:${f.id}`] }))} />)}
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
