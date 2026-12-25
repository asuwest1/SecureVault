import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { secretsApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Pager } from '@/components/Pager'
import { useSave } from '@/hooks/useSave'

const pageSize = 50

export function TrashPage() {
  const [page, setPage] = useState(1)
  const deleted = useQuery({ queryKey: ['deleted-secrets', page], queryFn: () => secretsApi.listDeleted(page, pageSize) })
  const { save, busy, error } = useSave('deleted-secrets', 'secrets')

  return <main className="max-w-3xl mx-auto p-6 space-y-4">
    <Link to="/">← Vault</Link><h1 className="text-2xl">Trash</h1>
    <p className="text-muted-foreground">Deleted secrets are kept for 30 days. You see the ones you can restore.</p>
    <ErrorBanner message={error} />
    {deleted.isLoading && <p>Loading...</p>}
    {deleted.isError && <p role="alert">Unable to load the trash.</p>}
    {deleted.data?.totalCount === 0 && <p>Nothing to restore.</p>}
    {!!deleted.data?.items.length && <ul className="border border-border rounded divide-y divide-border">
      {deleted.data.items.map(s => <li key={s.id} className="flex items-center justify-between gap-3 p-3">
        <span>{s.name}
          <span className="block text-sm text-muted-foreground">Deleted {new Date(s.deletedAt).toLocaleDateString()}{s.purgeAfter && `, removed for good after ${new Date(s.purgeAfter).toLocaleDateString()}`}</span>
        </span>
        <button className="border rounded px-3 py-1 text-sm" disabled={busy} onClick={() => save(() => secretsApi.restore(s.id))}>Restore</button>
      </li>)}
    </ul>}
    <Pager page={page} pageSize={pageSize} total={deleted.data?.totalCount ?? 0} onPage={setPage} />
  </main>
}
