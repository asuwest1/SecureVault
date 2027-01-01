import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { errorMessage, foldersApi, importApi, type ImportResult } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { flattenFolders } from '@/utils/folders'

const maxBytes = 9_000_000
const count = (n: number, noun: string) => `${n.toLocaleString()} ${noun}${n === 1 ? '' : 's'}`

export function ImportPage() {
  const cache = useQueryClient()
  const tree = useQuery({ queryKey: ['folders'], queryFn: () => foldersApi.list() })
  const folders = flattenFolders(tree.data ?? [])
  const [content, setContent] = useState('')
  const [chosenFolder, setChosenFolder] = useState('')
  const [preview, setPreview] = useState<ImportResult | null>(null)
  const [done, setDone] = useState<ImportResult | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const folderId = chosenFolder || folders[0]?.id || ''

  const chooseFile = async (file?: File) => {
    setPreview(null); setDone(null); setError(''); setContent('')
    if (!file) return
    if (file.size > maxBytes) return setError('This file is larger than 9 MB. Split it into smaller files.')
    setContent(await file.text())
  }

  const run = async (dryRun: boolean) => {
    setBusy(true)
    setError('')
    try {
      const result = await importApi.run({ content, folderId, dryRun })
      if (dryRun) return setPreview(result)
      setDone(result)
      setPreview(null)
      setContent('')
      await Promise.all(['secrets', 'folders'].map(key => cache.invalidateQueries({ queryKey: [key] })))
    } catch (err) {
      setError(errorMessage(err, 'Unable to import this file. Nothing was changed.'))
    } finally {
      setBusy(false)
    }
  }

  return <Page title="Import"
    description="Bring in passwords from a CSV file, or from KeePass using File → Export → KeePass XML (2.x). A CSV needs a first line naming its columns: name, username, password, url, notes, folder, tags.">
    <ErrorBanner message={error} />
    <ErrorBanner message={tree.isError ? 'Unable to load folders.' : ''} />

    {done ? <div role="status" className="panel max-w-xl space-y-4 p-5">
      <p className="heading">Imported {count(done.secrets, 'secret')}.</p>
      <p className="text-sm">The file you imported contains readable passwords. Check a few secrets, then delete it, and empty the recycle bin.</p>
      <Notes result={done} />
      <button className="btn" onClick={() => setDone(null)}>Import another file</button>
    </div> : <>
      <label className="label max-w-xl">File
        <input type="file" accept=".csv,.xml,.txt" onChange={e => void chooseFile(e.target.files?.[0])} className="field" />
      </label>
      <label className="label max-w-xl">Import into
        <select value={folderId} onChange={e => { setChosenFolder(e.target.value); setPreview(null) }} className="field">
          {folders.map(f => <option key={f.id} value={f.id}>{f.path}</option>)}
        </select>
      </label>
      {!preview && <button disabled={busy || !content || !folderId} onClick={() => void run(true)} className="btn btn-primary">Check file</button>}
      {preview && <div className="panel max-w-xl space-y-4 p-5">
        <p><strong>{count(preview.secrets, 'secret')}</strong> will be imported.{preview.existing > 0 && ` ${count(preview.existing, 'entry').replace('entrys', 'entries')} already in the vault will be left alone.`}</p>
        {preview.newFolders.length > 0 && <details className="text-sm"><summary>{count(preview.newFolders.length, 'new folder')}</summary>
          <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground">{preview.newFolders.map(f => <li key={f}>{f}</li>)}</ul>
        </details>}
        <Notes result={preview} />
        <p className="hint">People with access to the folder you chose will have the same access to everything imported into it.</p>
        <button disabled={busy || preview.secrets === 0} onClick={() => void run(false)} className="btn btn-primary">Import {count(preview.secrets, 'secret')}</button>
      </div>}
    </>}
  </Page>
}

function Notes({ result }: { result: ImportResult }) {
  return <>
    {result.skipped.length > 0 && <details open className="text-sm"><summary>{result.skipped.length.toLocaleString()} can't be imported</summary>
      <ul className="mt-1 list-disc space-y-1 pl-5 text-muted-foreground max-h-48 overflow-y-auto">{result.skipped.map((s, i) => <li key={i}>{s}</li>)}</ul>
    </details>}
    {result.warnings.map(w => <p key={w} className="text-sm">Not included: {w}</p>)}
  </>
}
