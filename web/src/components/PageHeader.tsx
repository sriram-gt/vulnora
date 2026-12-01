import type { ReactNode } from "react";

/** Page header (redesign §3/§12): an eyebrow, a display-size
 * title, a lede paragraph, and an optional actions slot. Every
 * page opens with one of these so the hierarchy is consistent
 * across the product. */
export default function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="vn-anim-in mb-8">
      {eyebrow && <p className="vn-eyebrow mb-3">{eyebrow}</p>}
      <div className="flex flex-wrap items-end justify-between gap-x-8 gap-y-4">
        <div className="max-w-3xl">
          <h1 className="vn-page-title">{title}</h1>
          {description && <p className="vn-lede mt-3">{description}</p>}
        </div>
        {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
      </div>
    </div>
  );
}
