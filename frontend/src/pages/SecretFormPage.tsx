import { useState, type FormEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { foldersApi, secretsApi, type FolderNode, type SecretDetail } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'

function flatten(nodes: FolderNode[], prefix = ''): { id: string; label: string }[] {
  return nodes.flatMap(n => [{ id: n.id, label: prefix + n.name }, ...flatten(n.children, prefix + n.name + ' / ')])
}
export function SecretFormPage() {
  const { id } = useParams()
  const folders = useQuery({ queryKey: ['folders'], queryFn: () => foldersApi.list() })
  const secret = useQuery({ queryKey: ['secret', id], queryFn: () => secretsApi.get(id!), enabled: !!id })
  if (folders.isLoading || (id && secret.isLoading)) return <p className="hint p-8">Loading...</p>
  if (folders.isError || (id && !secret.data)) return <p className="p-8">Unable to load this form. <Link to="/" className="link">Back to vault</Link></p>
  return <SecretForm key={id ?? 'new'} secret={secret.data} folders={flatten(folders.data ?? [])} />
}
function SecretForm({ secret, folders }: { secret?: SecretDetail; folders: { id: string; label: string }[] }) {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setSaving(true)
    setError('')
    const data = Object.fromEntries(form.entries())
    const value = String(data.value)
    const payload = { ...data, value: secret && !value ? undefined : value,
      tags: String(data.tags).split(',').map(t => t.trim()).filter(Boolean) }
    try {
      const result = secret ? await secretsApi.update(secret.id, payload) : await secretsApi.create(payload)
      await queryClient.invalidateQueries({ queryKey: ['secrets'] })
      await queryClient.invalidateQueries({ queryKey: ['secret', result.id] })
      await queryClient.invalidateQueries({ queryKey: ['secret-versions', result.id] })
      navigate(`/secrets/${result.id}`)
    } catch { setError('Unable to save. Check the fields and your folder permissions.') }
    finally { setSaving(false) }
  }
  return <Page title={secret ? 'Edit secret' : 'New secret'}>
    <ErrorBanner message={error} />
    <form onSubmit={save} className="grid max-w-2xl gap-5 sm:grid-cols-2" autoComplete="off">
      <label className="label sm:col-span-2">Name<input name="name" required maxLength={255} defaultValue={secret?.name} className="field" /></label>
      <label className="label">Folder<select name="folderId" required defaultValue={secret?.folderId ?? ''} className="field">
        <option value="" disabled>Select a folder</option>{folders.map(f => <option key={f.id} value={f.id}>{f.label}</option>)}
      </select></label>
      <label className="label">Type<select name="type" defaultValue={secret?.type ?? 'Password'} className="field">
        {['Password', 'ApiKey', 'Certificate', 'SshKey', 'Note'].map(t => <option key={t}>{t}</option>)}
      </select></label>
      <label className="label sm:col-span-2">{secret ? 'New value (leave blank to keep current value)' : 'Value'}<textarea name="value" required={!secret} rows={3} className="field font-mono" /></label>
      <label className="label">Username<input name="username" defaultValue={secret?.username} className="field" /></label>
      <label className="label">URL<input name="url" type="url" defaultValue={secret?.url} className="field" /></label>
      <label className="label sm:col-span-2">Notes<textarea name="notes" rows={3} defaultValue={secret?.notes} className="field" /></label>
      <label className="label sm:col-span-2">Tags (comma separated)<input name="tags" defaultValue={secret?.tags.join(', ')} className="field" /></label>
      <div className="flex gap-2 sm:col-span-2">
        <button disabled={saving} className="btn btn-primary">{saving ? 'Saving...' : 'Save secret'}</button>
        <Link to={secret ? `/secrets/${secret.id}` : '/'} className="btn">Cancel</Link>
      </div>
    </form>
  </Page>
}
