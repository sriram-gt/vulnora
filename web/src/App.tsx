import { Navigate, Route, Routes } from "react-router-dom";
import AppHeader from "./components/AppHeader";
import Dashboard from "./pages/Dashboard";
import Findings from "./pages/Findings";
import Assessments from "./pages/Assessments";
import AssessmentDetail from "./pages/AssessmentDetail";
import FindingDetail from "./pages/FindingDetail";
import Comparison from "./pages/Comparison";
import Reports from "./pages/Reports";
import Scans from "./pages/Scans";
import Settings from "./pages/Settings";

/** App shell (redesign §3): the header is AppHeader — sticky,
 * translucent, text-link nav with an underline active indicator
 * on desktop and a drawer on mobile. The skip link (first tab
 * stop) and the <main id="main-content"> landmark are unchanged,
 * so keyboard users bypass the nav on every page. Routes are
 * unchanged from Phase 8. */
export function Shell() {
  return (
    <div className="min-h-screen bg-void text-ink-body">
      <a href="#main-content" className="vn-skip-link">Skip to main content</a>
      <AppHeader />
      <main id="main-content">
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/findings" element={<Findings />} />
          <Route path="/assessments" element={<Assessments />} />
          <Route path="/reports" element={<Reports />} />
          <Route path="/compare" element={<Comparison />} />
          <Route path="/scans" element={<Scans />} />
          <Route path="/scans/:jobId" element={<Scans />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="/assessments/:id" element={<AssessmentDetail />} />
          <Route path="/assessments/:aid/findings/:fid" element={<FindingDetail />} />
          {/* The old /projects page folded into Assessments. */}
          <Route path="/projects" element={<Navigate to="/assessments" replace />} />
          <Route path="*" element={<div className="vn-page">Page not found.</div>} />
        </Routes>
      </main>
    </div>
  );
}
