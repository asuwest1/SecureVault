import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { foldersApi, rolesApi, type FolderNode } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { PermissionEditor } from '@/components/PermissionEditor'
import { useSave } from '@/hooks/useSave'

interface FlatFolder extends FolderNode { path: string }
function flatten(nodes: FolderNode[], parent = ''): FlatFolder[] {
  return nodes.flatMap(n => {
    const path = parent ? `${parent} / ${n.name}` : n.name
    return [{ ...n, path }, ...flatten(n.children, path)]
  })
}
const inputClass = 'border border-input rounded p-2 bg-background text-sm'

export function FoldersPage() {
  const tree = useQuery({ queryKey: ['folders'], queryFn: () => foldersApi.list() })
  const [selectedId, setSelectedId] = useState<string>()
  const { save, busy, error, clearError } = useSave('folders')
  const folders = flatten(tree.data ?? [])
  const selected = folders.find(f => f.id === selectedId)

  const create = (event: FormEvent<HTMLFormElement>, parentFolderId?: string) => {
    event.preventDefault()
    const element = event.currentTarget
    const name = String(new FormData(element).get('name')).trim()
    if (name) save(() => foldersApi.create({ name, parentFolderId }), { onSuccess: () => element.reset() })
  }

  return <main className="max-w-4xl mx-auto p-6 space-y-4">
    <Link to="/">← Vault</Link><h1 className="text-2xl">Folders</h1>
    <ErrorBanner message={error} />
    {tree.isError && <p role="alert">Unable to load folders.</p>}
    <div className="grid gap-6 md:grid-cols-2">
      <section className="space-y-3">
        <ul className="border border-border rounded divide-y divide-border">
          {folders.map(f => <li key={f.id}>
            <button onClick={() => { setSelectedId(f.id); clearError() }} aria-current={f.id === selectedId}
              style={{ paddingLeft: `${0.75 + f.depth * 1.25}rem` }}
              className={`w-full text-left pr-3 py-2 text-sm hover:bg-accent ${f.id === selectedId ? 'bg-accent' : ''}`}>{f.name}</button>
          </li>)}
        </ul>
        <form onSubmit={e => create(e)} className="flex gap-2">
          <input name="name" required maxLength={255} aria-label="New top-level folder" placeholder="New top-level folder" className={`${inputClass} flex-1`} />
          <button disabled={busy} className="border rounded px-3 text-sm">Create</button>
        </form>
      </section>

      {!selected && <p className="text-muted-foreground">Select a folder to rename it, add a subfolder or set permissions.</p>}
      {selected && <section key={selected.id} className="space-y-5">
        <h2 className="text-lg font-semibold">{selected.path}</h2>
        <form className="flex gap-2" onSubmit={e => {
          e.preventDefault()
          const name = String(new FormData(e.currentTarget).get('name')).trim()
          if (name && name !== selected.name) save(() => foldersApi.update(selected.id, { name }))
        }}>
          <input name="name" required maxLength={255} aria-label="Folder name" defaultValue={selected.name} className={`${inputClass} flex-1`} />
          <button disabled={busy} className="border rounded px-3 text-sm">Rename</button>
        </form>
        <form onSubmit={e => create(e, selected.id)} className="flex gap-2">
          <input name="name" required maxLength={255} aria-label="New subfolder" placeholder="New subfolder" className={`${inputClass} flex-1`} />
          <button disabled={busy} className="border rounded px-3 text-sm">Create</button>
        </form>
        <FolderPermissions folderId={selected.id} />
        <button disabled={busy} className="text-sm text-destructive hover:underline" onClick={() => {
          if (confirm(`Delete the folder ${selected.path}?`))
            save(() => foldersApi.delete(selected.id), { onSuccess: () => setSelectedId(undefined) })
        }}>Delete folder</button>
      </section>}
    </div>
  </main>
}

function FolderPermissions({ folderId }: { folderId: string }) {
  const acl = useQuery({ queryKey: ['folder-acl', folderId], queryFn: () => foldersApi.getAcl(folderId) })
  const roles = useQuery({ queryKey: ['roles'], queryFn: () => rolesApi.list() })
  const { save, busy, error } = useSave('folder-acl')
  return <div className="space-y-2">
    <h3 className="font-semibold">Permissions</h3>
    <p className="text-sm text-muted-foreground">These apply here and in every subfolder. Permissions from parent folders also apply, and aren't shown.</p>
    <ErrorBanner message={error} />
    {(acl.isError || roles.isError) && <p role="alert">Unable to load permissions.</p>}
    {acl.data && roles.data && <PermissionEditor entries={acl.data} roles={roles.data} names={['View', 'Add', 'Change', 'Delete']} busy={busy}
      onSet={(roleId, permissions) => save(() => foldersApi.setAcl(folderId, roleId, permissions))}
      onRemove={entry => save(() => foldersApi.setAcl(folderId, entry.roleId, 0))} />}
  </div>
}
