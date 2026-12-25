import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { secretsApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { RevealButton } from '@/components/vault/RevealButton'
import { useSave } from '@/hooks/useSave'

export function VersionHistory({ secretId }: { secretId: string }) {
  const versions = useQuery({ queryKey: ['secret-versions', secretId], queryFn: () => secretsApi.getVersions(secretId) })
  const { save, busy, error } = useSave('secret-versions', 'secret')
  const [revealError, setRevealError] = useState('')

  return <section className="mt-6 space-y-2">
    <h2 className="text-lg font-semibold">Previous values</h2>
    <ErrorBanner message={error || revealError} />
    {versions.isError && <p role="alert">Unable to load previous values.</p>}
    {versions.data?.length === 0 && <p className="text-sm text-muted-foreground">The value hasn't been changed yet.</p>}
    {!!versions.data?.length && <ul className="border border-border rounded divide-y divide-border">
      {versions.data.map(v => <li key={v.id} className="flex flex-wrap items-center justify-between gap-3 p-3 text-sm">
        <span>Version {v.versionNumber}<span className="block text-muted-foreground">Replaced {new Date(v.createdAt).toLocaleString()}</span></span>
        <span className="flex items-center gap-3">
          <RevealButton secretId={secretId} versionNumber={v.versionNumber} onError={setRevealError} />
          <button className="border rounded px-3 py-1.5" disabled={busy} onClick={() => {
            if (confirm(`Make version ${v.versionNumber} the current value? The value it replaces is kept here.`))
              save(() => secretsApi.restoreVersion(secretId, v.versionNumber))
          }}>Restore</button>
        </span>
      </li>)}
    </ul>}
  </section>
}
