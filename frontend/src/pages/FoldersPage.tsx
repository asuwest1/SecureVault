import { useState, type FormEvent } from 'react'
import { useQuery } from '@tanstack/react-query'
import { foldersApi, rolesApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { PermissionEditor } from '@/components/PermissionEditor'
import { useSave } from '@/hooks/useSave'
import { flattenFolders } from '@/utils/folders'

export function FoldersPage() {
  const tree = useQuery({ queryKey: ['folders'], queryFn: () => foldersApi.list() })
  const [selectedId, setSelectedId] = useState<string>()
  const { save, busy, error, clearError } = useSave('folders')
  const folders = flattenFolders(tree.data ?? [])
  const selected = folders.find(f => f.id === selectedId)

  const create = (event: FormEvent<HTMLFormElement>, parentFolderId?: string) => {
    event.preventDefault()
    const element = event.currentTarget
    const name = String(new FormData(element).get('name')).trim()
    if (name) save(() => foldersApi.create({ name, parentFolderId }), { onSuccess: () => element.reset() })
  }

  return <Page title="Folders" wide>
    <ErrorBanner message={error} />
    <ErrorBanner message={tree.isError ? 'Unable to load folders.' : ''} />
    <div className="grid items-start gap-8 lg:grid-cols-[minmax(0,2fr)_minmax(0,3fr)]">
      <section className="space-y-3">
        <ul className="panel space-y-0.5 p-2">
          {folders.map(f => <li key={f.id}>
            <button onClick={() => { setSelectedId(f.id); clearError() }} aria-current={f.id === selectedId}
              style={{ paddingLeft: `${0.75 + f.depth * 1.25}rem` }}
              className={`w-full rounded-md py-2 pr-3 text-left text-sm hover:bg-accent ${f.id === selectedId ? 'bg-accent font-medium' : 'text-muted-foreground'}`}>{f.name}</button>
          </li>)}
        </ul>
        <form onSubmit={e => create(e)} className="flex gap-2">
          <input name="name" required maxLength={255} aria-label="New top-level folder" placeholder="New top-level folder" className="field field-inline" />
          <button disabled={busy} className="btn">Create</button>
        </form>
      </section>

      {!selected && <p className="hint">Select a folder to rename it, add a subfolder or set permissions.</p>}
      {selected && <section key={selected.id} className="space-y-6">
        <h2 className="heading">{selected.path}</h2>
        <form className="flex gap-2" onSubmit={e => {
          e.preventDefault()
          const name = String(new FormData(e.currentTarget).get('name')).trim()
          if (name && name !== selected.name) save(() => foldersApi.update(selected.id, { name }))
        }}>
          <input name="name" required maxLength={255} aria-label="Folder name" defaultValue={selected.name} className="field field-inline" />
          <button disabled={busy} className="btn">Rename</button>
        </form>
        <form onSubmit={e => create(e, selected.id)} className="flex gap-2">
          <input name="name" required maxLength={255} aria-label="New subfolder" placeholder="New subfolder" className="field field-inline" />
          <button disabled={busy} className="btn">Create</button>
        </form>
        <FolderPermissions folderId={selected.id} />
        <button disabled={busy} className="btn btn-danger" onClick={() => {
          if (confirm(`Delete the folder ${selected.path}?`))
            save(() => foldersApi.delete(selected.id), { onSuccess: () => setSelectedId(undefined) })
        }}>Delete folder</button>
      </section>}
    </div>
  </Page>
}

function FolderPermissions({ folderId }: { folderId: string }) {
  const acl = useQuery({ queryKey: ['folder-acl', folderId], queryFn: () => foldersApi.getAcl(folderId) })
  const roles = useQuery({ queryKey: ['roles'], queryFn: () => rolesApi.list() })
  const { save, busy, error } = useSave('folder-acl')
  return <div className="space-y-3">
    <h3 className="font-semibold">Permissions</h3>
    <p className="hint">These apply here and in every subfolder. Permissions from parent folders also apply, and aren't shown.</p>
    <ErrorBanner message={error} />
    <ErrorBanner message={acl.isError || roles.isError ? 'Unable to load permissions.' : ''} />
    {acl.data && roles.data && <PermissionEditor entries={acl.data} roles={roles.data} names={['View', 'Add', 'Change', 'Delete']} busy={busy}
      onSet={(roleId, permissions) => save(() => foldersApi.setAcl(folderId, roleId, permissions))}
      onRemove={entry => save(() => foldersApi.setAcl(folderId, entry.roleId, 0))} />}
  </div>
}
