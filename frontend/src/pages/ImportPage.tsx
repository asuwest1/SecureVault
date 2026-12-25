import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { errorMessage, foldersApi, importApi, type ImportResult } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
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

  return <main className="max-w-2xl mx-auto p-6 space-y-4">
    <Link to="/">← Vault</Link><h1 className="text-2xl">Import</h1>
    <p className="text-muted-foreground">Bring in passwords from a CSV file, or from KeePass using File → Export → KeePass XML (2.x). A CSV needs a first line naming its columns: name, username, password, url, notes, folder, tags.</p>
    <ErrorBanner message={error} />
    {tree.isError && <p role="alert">Unable to load folders.</p>}

    {done ? <div role="status" className="border border-border rounded p-4 space-y-3">
      <p>Imported {count(done.secrets, 'secret')}.</p>
      <p className="text-sm">The file you imported contains readable passwords. Check a few secrets, then delete it, and empty the recycle bin.</p>
      <Notes result={done} />
      <button className="border rounded px-3 py-2 text-sm" onClick={() => setDone(null)}>Import another file</button>
    </div> : <>
      <label className="block text-sm">File
        <input type="file" accept=".csv,.xml,.txt" onChange={e => void chooseFile(e.target.files?.[0])} className="block mt-1" />
      </label>
      <label className="block text-sm">Import into
        <select value={folderId} onChange={e => { setChosenFolder(e.target.value); setPreview(null) }} className="block mt-1 border border-input rounded p-2 bg-background">
          {folders.map(f => <option key={f.id} value={f.id}>{f.path}</option>)}
        </select>
      </label>
      {!preview && <button disabled={busy || !content || !folderId} onClick={() => void run(true)} className="border rounded px-4 py-2 text-sm disabled:opacity-50">Check file</button>}
      {preview && <div className="border border-border rounded p-4 space-y-3">
        <p><strong>{count(preview.secrets, 'secret')}</strong> will be imported.{preview.existing > 0 && ` ${count(preview.existing, 'entry').replace('entrys', 'entries')} already in the vault will be left alone.`}</p>
        {preview.newFolders.length > 0 && <details className="text-sm"><summary>{count(preview.newFolders.length, 'new folder')}</summary>
          <ul className="list-disc pl-5">{preview.newFolders.map(f => <li key={f}>{f}</li>)}</ul>
        </details>}
        <Notes result={preview} />
        <p className="text-sm text-muted-foreground">People with access to the folder you chose will have the same access to everything imported into it.</p>
        <button disabled={busy || preview.secrets === 0} onClick={() => void run(false)} className="px-4 py-2 rounded bg-primary text-primary-foreground text-sm disabled:opacity-50">Import {count(preview.secrets, 'secret')}</button>
      </div>}
    </>}
  </main>
}

function Notes({ result }: { result: ImportResult }) {
  return <>
    {result.skipped.length > 0 && <details open className="text-sm"><summary>{result.skipped.length.toLocaleString()} can't be imported</summary>
      <ul className="list-disc pl-5 max-h-48 overflow-y-auto">{result.skipped.map((s, i) => <li key={i}>{s}</li>)}</ul>
    </details>}
    {result.warnings.map(w => <p key={w} className="text-sm">Not included: {w}</p>)}
  </>
}
