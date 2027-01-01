import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { secretsApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { Pager } from '@/components/Pager'
import { useSave } from '@/hooks/useSave'

const pageSize = 50

export function TrashPage() {
  const [page, setPage] = useState(1)
  const deleted = useQuery({ queryKey: ['deleted-secrets', page], queryFn: () => secretsApi.listDeleted(page, pageSize) })
  const { save, busy, error } = useSave('deleted-secrets', 'secrets')

  return <Page title="Trash" description="Deleted secrets are kept for 30 days. You see the ones you can restore.">
    <ErrorBanner message={error} />
    {deleted.isLoading && <p className="hint">Loading...</p>}
    <ErrorBanner message={deleted.isError ? 'Unable to load the trash.' : ''} />
    {deleted.data?.totalCount === 0 && <p className="panel p-8 text-center text-muted-foreground">Nothing to restore.</p>}
    {!!deleted.data?.items.length && <ul className="rows">
      {deleted.data.items.map(s => <li key={s.id} className="flex items-center justify-between gap-3 px-4 py-3">
        <span className="font-medium">{s.name}
          <span className="block font-normal text-muted-foreground">Deleted {new Date(s.deletedAt).toLocaleDateString()}{s.purgeAfter && `, removed for good after ${new Date(s.purgeAfter).toLocaleDateString()}`}</span>
        </span>
        <button className="btn" disabled={busy} onClick={() => save(() => secretsApi.restore(s.id))}>Restore</button>
      </li>)}
    </ul>}
    <Pager page={page} pageSize={pageSize} total={deleted.data?.totalCount ?? 0} onPage={setPage} />
  </Page>
}
