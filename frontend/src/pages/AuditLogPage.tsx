import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, ShieldCheck } from 'lucide-react'
import { auditApi, errorMessage, type AuditCheck } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { Pager } from '@/components/Pager'

const pageSize = 100

export function AuditLogPage() {
  const [page, setPage] = useState(1)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [check, setCheck] = useState<AuditCheck | null>(null)
  const { data, isLoading, isError } = useQuery({
    queryKey: ['audit', page],
    queryFn: () => auditApi.list({ page, pageSize }),
  })

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true)
    setError('')
    try { await action() }
    catch (err) { setError(errorMessage(err, fallback)) }
    finally { setBusy(false) }
  }

  return (
    <Page title="Audit Log" wide actions={<>
      <button className="btn" disabled={busy} onClick={() => run(async () => { setCheck(null); setCheck(await auditApi.verify()) }, 'Unable to check the log.')}>
        <ShieldCheck size={15} /> Check for tampering
      </button>
      <button className="btn" disabled={busy} onClick={() => run(() => auditApi.downloadCsv(), 'Export failed.')}>
        <Download size={15} /> Export CSV
      </button>
    </>}>
      <ErrorBanner message={error || (isError ? 'Unable to load the audit log.' : '')} />
      {check?.valid && <p role="status" className="notice border-success/35 bg-success/10">
        No tampering found. {check.checked.toLocaleString()} entries checked{check.since && `, going back to ${new Date(check.since).toLocaleDateString()}`}.
        {check.unprotected > 0 && ` ${check.unprotected.toLocaleString()} older entries were written before this protection existed and can't be checked.`}
      </p>}
      {check && !check.valid && <div role="alert" className="notice notice-error">
        <p className="font-semibold">The audit log was changed outside SecureVault.</p>
        <p>{check.problem}{check.problemEntryId != null && ` Entry ${check.problemEntryId}.`} The {check.checked.toLocaleString()} entries before it are intact. Keep the database and its backups as they are, and compare with the entries in your syslog server.</p>
      </div>}

      {isLoading && <p className="hint">Loading...</p>}
      {data && <div className="panel relative overflow-x-auto">
        <table className="data-table">
          <thead><tr>{['Entry', 'Time', 'Action', 'Actor', 'Target', 'IP'].map(h =>
            <th key={h}>{h}</th>)}</tr></thead>
          <tbody>
            {data.items.map(entry => <tr key={entry.id}>
              <td className="tabular-nums text-muted-foreground">{entry.id}</td>
              <td className="text-muted-foreground">{new Date(entry.eventTime).toLocaleString()}</td>
              <td className="font-medium">{entry.action}</td>
              <td>{entry.actorUsername ?? '—'}</td>
              <td className="text-muted-foreground">{entry.targetType ? `${entry.targetType} ${entry.targetId?.slice(0, 8) ?? ''}` : '—'}</td>
              <td className="text-muted-foreground">{entry.ipAddress ?? '—'}</td>
            </tr>)}
          </tbody>
        </table>
      </div>}
      <Pager page={page} pageSize={pageSize} total={data?.totalCount ?? 0} onPage={setPage} />
    </Page>
  )
}
