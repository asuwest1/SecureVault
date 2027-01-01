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

  return <section className="space-y-3 pt-4">
    <h2 className="heading">Previous values</h2>
    <ErrorBanner message={error || revealError} />
    <ErrorBanner message={versions.isError ? 'Unable to load previous values.' : ''} />
    {versions.data?.length === 0 && <p className="hint">The value hasn't been changed yet.</p>}
    {!!versions.data?.length && <ul className="rows">
      {versions.data.map(v => <li key={v.id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
        <span className="font-medium">Version {v.versionNumber}<span className="block font-normal text-muted-foreground">Replaced {new Date(v.createdAt).toLocaleString()}</span></span>
        <span className="flex flex-wrap items-center gap-3">
          <RevealButton secretId={secretId} versionNumber={v.versionNumber} onError={setRevealError} />
          <button className="btn" disabled={busy} onClick={() => {
            if (confirm(`Make version ${v.versionNumber} the current value? The value it replaces is kept here.`))
              save(() => secretsApi.restoreVersion(secretId, v.versionNumber))
          }}>Restore</button>
        </span>
      </li>)}
    </ul>}
  </section>
}
