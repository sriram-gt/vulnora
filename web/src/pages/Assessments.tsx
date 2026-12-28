import "../styles/repository.css";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api, AssessmentSummary } from "../api";
import { EmptyState, ErrorState, LoadingState } from "../components/States";
import PageHeader from "../components/PageHeader";
import AssessmentTimeline from "../components/AssessmentTimeline";

/** Group the newest-first history by project identity, not directory name. */
export default function Assessments() {
  const [items, setItems] = useState<AssessmentSummary[] | null>(null);
  const [error, setError] = useState("");
  const [comparePick, setComparePick] = useState<Record<string, { a: string; b: string }>>({});
  const load = () => {
    setError("");
    api.assessments().then(setItems).catch((e) => setError(String(e)));
  };
  useEffect(() => { load(); }, []);

  const byProject = useMemo(() => {
    const groups = new Map<string, AssessmentSummary[]>();
    for (const a of items ?? []) {
      // F5 (Phase 8 review): group by project IDENTITY (project_id,
      // falling back to the project path for rows that predate it),
      // never by project_name — two different projects can share a
      // directory basename, and grouping by name would conflate
      // their histories and offer cross-project comparisons.
      const key = a.project_id ?? a.target;
      const list = groups.get(key) ?? [];
      list.push(a);
      groups.set(key, list);
    }
    // A comparison runs from the earlier scan to the later one. Sort each
    // project independently so "latest" never depends on response ordering.
    for (const list of groups.values()) {
      list.sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at));
    }
    return [...groups.entries()];
  }, [items]);

  return (
    <div className="vn-page repo-workspace">
      <PageHeader
        title="Assessments"
        description="Follow a repository over time. Each scan adds a new assessment; earlier results stay in the timeline."
      />
      {error ? (
        <ErrorState message={error} onRetry={load} />
      ) : !items ? (
        <LoadingState label="Loading assessments…" />
      ) : items.length === 0 ? (
        <EmptyState title="No assessments yet">
          <p>Run a scan from the <Link to="/scans" className="vn-link">Scans page</Link>.</p>
        </EmptyState>
      ) : (
        <div className="repo-project-library">
          {byProject.map(([key, list]) => {
            const name = list[0].project_name;
            const pick = comparePick[key] ?? { a: list[1]?.id ?? "", b: list[0]?.id ?? "" };
            return (
              <section key={key} className="repo-project vn-anim-in" aria-label={`Assessments for ${name}`}>
                <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
                  <h2 className="vn-section-title !text-xl">{name}</h2>
                  <p className="text-sm text-ink-muted">
                    {list.length} assessment{list.length === 1 ? "" : "s"} · latest: {list[0].total} findings ·{" "}
                    <Link to={`/assessments/${list[0].id}`} className="vn-link">View latest →</Link>
                  </p>
                </div>
                <p className="text-sm text-ink-muted break-all mt-1">{list[0].target}</p>
                {list.length >= 2 && (
                  <div className="repo-compare-options">
                    <span className="text-sm text-ink-muted">Compare:</span>
                    <label className="repo-control">Baseline
                      <select value={pick.a} onChange={(e) => setComparePick((p) => ({ ...p, [key]: { ...pick, a: e.target.value } }))} className="vn-field" aria-label={`Baseline assessment for ${name}`}>
                        {list.map((x) => <option key={x.id} value={x.id}>{new Date(x.created_at).toLocaleString()} · {x.id}</option>)}
                      </select>
                    </label>
                    <label className="repo-control">Later scan
                      <select value={pick.b} onChange={(e) => setComparePick((p) => ({ ...p, [key]: { ...pick, b: e.target.value } }))} className="vn-field" aria-label={`Later assessment for ${name}`}>
                        {list.map((x) => <option key={x.id} value={x.id}>{new Date(x.created_at).toLocaleString()} · {x.id}</option>)}
                      </select>
                    </label>
                    {pick.a && pick.b && pick.a !== pick.b ? (
                      <Link to={`/compare?a=${pick.a}&b=${pick.b}`} className="vn-link text-sm">Compare →</Link>
                    ) : (
                      <span className="text-ink-muted text-sm">Pick two different scans.</span>
                    )}
                  </div>
                )}
                <AssessmentTimeline assessments={list} />
              </section>
            );
          })}
        </div>
      )}
    </div>
  );
}
