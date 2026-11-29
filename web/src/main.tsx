import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Link, Route, Routes } from "react-router-dom";
import "./index.css";
import Dashboard from "./pages/Dashboard";
import Projects from "./pages/Projects";
import AssessmentDetail from "./pages/AssessmentDetail";
import FindingDetail from "./pages/FindingDetail";

function Shell() {
  return (
    <div className="min-h-screen bg-[#05060a]">
      <nav className="border-b border-slate-800 px-8 py-3 flex gap-6 items-center">
        <Link to="/" className="font-bold text-lg">VULNORA <span className="text-sky-400 text-xs font-normal">prototype</span></Link>
        <Link to="/" className="text-sm text-slate-300 hover:text-white">Dashboard</Link>
        <Link to="/projects" className="text-sm text-slate-300 hover:text-white">Projects</Link>
      </nav>
      <Routes>
        <Route path="/" element={<Dashboard />} />
        <Route path="/projects" element={<Projects />} />
        <Route path="/assessments/:id" element={<AssessmentDetail />} />
        <Route path="/assessments/:aid/findings/:fid" element={<FindingDetail />} />
        <Route path="*" element={<div className="p-8">Page not found.</div>} />
      </Routes>
    </div>
  );
}
ReactDOM.createRoot(document.getElementById("root")!).render(<React.StrictMode><BrowserRouter><Shell /></BrowserRouter></React.StrictMode>);

