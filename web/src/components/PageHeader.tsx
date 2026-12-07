import type { ReactNode } from "react";

/** Page header: a display-size title, a lede paragraph, and an
 * optional actions slot. Every page opens with one of these so
 * the hierarchy is consistent across the product. There is no
 * eyebrow line: the uppercase micro-heading above the title was
 * part of the generic-dashboard look, and the title plus lede
 * carry the page's identity on their own. */
export default function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: ReactNode;
  actions?: ReactNode;
}) {
  return (
    <div className="vn-anim-in mb-8">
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
