import { useState } from "react";
import type { Evidence } from "../api";

/** One evidence excerpt: a mono file:line header, the excerpt in a
 * <pre> that wraps long unbreakable tokens (whitespace-pre-wrap
 * break-all — a long token previously forced the page to 467px wide
 * at a 390px viewport; this must survive the redesign), and a
 * per-excerpt Copy button with "Copied" feedback. Items are flat
 * rows separated by hairlines — no card per excerpt. The excerpt
 * itself keeps a faint flat background so code reads as code. */
function EvidenceItem({ e }: { e: Evidence }) {
  const [copied, setCopied] = useState(false);
  async function copy() {
    try {
      await navigator.clipboard.writeText(e.excerpt);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }
  return (
    <li className="border-t border-line py-3 first:border-t-0 first:pt-0 text-sm min-w-0">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <code className="text-primary-bright break-all">{e.file}{e.line ? `:${e.line}` : ""}</code>
        <button type="button" onClick={copy} className="vn-btn vn-btn-ghost !py-1 !px-2 text-xs shrink-0">
          {copied ? "Copied" : "Copy"}
        </button>
      </div>
      <pre className="whitespace-pre-wrap break-all rounded-md bg-abyss px-3 py-2 text-ink-body mt-2 text-xs">{e.excerpt}</pre>
    </li>
  );
}

export default function EvidenceViewer({ evidence }: { evidence: Evidence[] }) {
  if (evidence.length === 0) return <p className="text-ink-muted text-sm">No evidence recorded.</p>;
  return (
    <ul className="border-b border-line">
      {evidence.map((e, i) => <EvidenceItem key={i} e={e} />)}
    </ul>
  );
}
