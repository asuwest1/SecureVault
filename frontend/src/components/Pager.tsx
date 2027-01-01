export function Pager({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  // Restoring the last item on the last page leaves it empty; keep a way back
  if (pages === 1 && page === 1) return null
  return <nav aria-label="Pages" className="flex items-center justify-between text-sm">
    <button className="btn" disabled={page <= 1} onClick={() => onPage(Math.min(page - 1, pages))}>Previous</button>
    <span className="tabular-nums text-muted-foreground">Page {page} of {pages} ({total} in total)</span>
    <button className="btn" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
  </nav>
}
