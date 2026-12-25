export function Pager({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (page: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize))
  // Restoring the last item on the last page leaves it empty; keep a way back
  if (pages === 1 && page === 1) return null
  return <nav aria-label="Pages" className="flex items-center justify-between pt-4 text-sm">
    <button className="border border-border rounded px-3 py-1 disabled:opacity-50" disabled={page <= 1} onClick={() => onPage(Math.min(page - 1, pages))}>Previous</button>
    <span className="text-muted-foreground">Page {page} of {pages} ({total} in total)</span>
    <button className="border border-border rounded px-3 py-1 disabled:opacity-50" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</button>
  </nav>
}
