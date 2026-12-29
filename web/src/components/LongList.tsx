import { Fragment, useState, type ReactNode } from 'react';

/**
 * Renders the first rows of a list and the rest on request. A site can have
 * thousands of devices, and that many rows make the page slow. `colSpan`: the
 * rows are table rows.
 */
export function LongList<T>({
  items,
  children,
  step = 200,
  colSpan,
}: {
  items: T[];
  children: (item: T, index: number) => ReactNode;
  step?: number;
  colSpan?: number;
}) {
  const [limit, setLimit] = useState(step);
  const more = items.length > limit && (
    <button type="button" className="btn btn-sm btn-ghost long-list-more" onClick={() => setLimit(limit + step)}>
      Show {Math.min(step, items.length - limit)} more ({limit} of {items.length} shown)
    </button>
  );
  return (
    <>
      {items.slice(0, limit).map((item, i) => (
        <Fragment key={i}>{children(item, i)}</Fragment>
      ))}
      {more && (colSpan ? <tr><td colSpan={colSpan}>{more}</td></tr> : more)}
    </>
  );
}
