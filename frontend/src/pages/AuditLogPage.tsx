import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { ArrowLeft, Download, ShieldCheck } from 'lucide-react'
import { auditApi, errorMessage, type AuditCheck } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Pager } from '@/components/Pager'

const pageSize = 100
const buttonClass = 'flex items-center gap-1.5 px-3 py-1.5 rounded border border-border text-sm hover:bg-accent disabled:opacity-50'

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
    <div className="min-h-screen bg-background">
      <div className="max-w-6xl mx-auto p-6 space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <Link to="/" aria-label="Back to vault" className="text-muted-foreground hover:text-foreground"><ArrowLeft size={20} /></Link>
          <h1 className="text-xl font-semibold mr-auto">Audit Log</h1>
          <button className={buttonClass} disabled={busy} onClick={() => run(async () => { setCheck(null); setCheck(await auditApi.verify()) }, 'Unable to check the log.')}>
            <ShieldCheck size={14} /> Check for tampering
          </button>
          <button className={buttonClass} disabled={busy} onClick={() => run(() => auditApi.downloadCsv(), 'Export failed.')}>
            <Download size={14} /> Export CSV
          </button>
        </div>

        <ErrorBanner message={error} />
        {check?.valid && <p role="status" className="p-3 rounded border border-border text-sm">
          No tampering found. {check.checked.toLocaleString()} entries checked{check.since && `, going back to ${new Date(check.since).toLocaleDateString()}`}.
          {check.unprotected > 0 && ` ${check.unprotected.toLocaleString()} older entries were written before this protection existed and can't be checked.`}
        </p>}
        {check && !check.valid && <div role="alert" className="p-3 rounded bg-destructive/10 text-destructive text-sm">
          <p className="font-semibold">The audit log was changed outside SecureVault.</p>
          <p>{check.problem}{check.problemEntryId != null && ` Entry ${check.problemEntryId}.`} The {check.checked.toLocaleString()} entries before it are intact. Keep the database and its backups as they are, and compare with the entries in your syslog server.</p>
        </div>}

        {isLoading && <p className="text-center text-muted-foreground py-8">Loading...</p>}
        {isError && <p role="alert">Unable to load the audit log.</p>}
        {data && <div className="rounded-lg border border-border overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="bg-muted"><tr>{['Entry', 'Time', 'Action', 'Actor', 'Target', 'IP'].map(h =>
              <th key={h} className="px-4 py-2 text-left font-medium text-muted-foreground">{h}</th>)}</tr></thead>
            <tbody className="divide-y divide-border">
              {data.items.map(entry => <tr key={entry.id} className="hover:bg-muted/50">
                <td className="px-4 py-2 font-mono text-xs text-muted-foreground">{entry.id}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted-foreground whitespace-nowrap">{new Date(entry.eventTime).toLocaleString()}</td>
                <td className="px-4 py-2"><span className="text-xs bg-secondary px-1.5 py-0.5 rounded">{entry.action}</span></td>
                <td className="px-4 py-2 text-xs">{entry.actorUsername ?? '—'}</td>
                <td className="px-4 py-2 text-xs text-muted-foreground">{entry.targetType ? `${entry.targetType} ${entry.targetId?.slice(0, 8) ?? ''}` : '—'}</td>
                <td className="px-4 py-2 font-mono text-xs text-muted-foreground">{entry.ipAddress ?? '—'}</td>
              </tr>)}
            </tbody>
          </table>
        </div>}
        <Pager page={page} pageSize={pageSize} total={data?.totalCount ?? 0} onPage={setPage} />
      </div>
    </div>
  )
}
