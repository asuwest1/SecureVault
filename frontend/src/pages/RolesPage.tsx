import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { rolesApi, usersApi, type Role, type UserSummary } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { useSave } from '@/hooks/useSave'

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? '' : 's'}`

export function RolesPage() {
  const roles = useQuery({ queryKey: ['roles'], queryFn: () => rolesApi.list() })
  const [selectedId, setSelectedId] = useState<string>()
  const { save, busy, error, clearError } = useSave('roles')
  const selected = roles.data?.find(r => r.id === selectedId)

  const create = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const element = event.currentTarget
    save(() => rolesApi.create(readRole(element)), { onSuccess: () => element.reset() })
  }

  return <Page title="Roles" wide
    description={<>Roles decide what people can do. Give a role access under <Link to="/admin/folders" className="link">Folders</Link>, or on a single secret's page.</>}>
    <ErrorBanner message={error} />
    <ErrorBanner message={roles.isError ? 'Unable to load roles.' : ''} />
    <div className="grid items-start gap-8 lg:grid-cols-2">
      <section className="space-y-4">
        {roles.data?.length === 0 && <p className="hint">No roles yet.</p>}
        {!!roles.data?.length && <ul className="rows">
          {roles.data.map(r => <li key={r.id}>
            <button onClick={() => { setSelectedId(r.id); clearError() }} aria-current={r.id === selectedId}
              className={`w-full px-4 py-3 text-left hover:bg-accent ${r.id === selectedId ? 'bg-accent' : ''}`}>
              <span className="font-medium">{r.name}</span> <span className="text-muted-foreground">{count(r.memberCount, 'member')}</span>
              {r.description && <span className="block text-muted-foreground">{r.description}</span>}
            </button>
          </li>)}
        </ul>}
        <form onSubmit={create} className="panel space-y-4 p-4">
          <h2 className="font-semibold">New role</h2>
          <RoleFields />
          <button disabled={busy} className="btn btn-primary">Create role</button>
        </form>
      </section>
      {selected && <RoleDetail key={selected.id} role={selected} onDeleted={() => setSelectedId(undefined)} />}
    </div>
  </Page>
}

function readRole(form: HTMLFormElement) {
  const data = new FormData(form)
  return { name: String(data.get('name')).trim(), description: String(data.get('description')).trim() }
}

function RoleFields({ role }: { role?: Role }) {
  return <>
    <label className="label">Name<input name="name" required maxLength={100} pattern=".*\S.*" defaultValue={role?.name} className="field" /></label>
    <label className="label">Description<input name="description" maxLength={500} defaultValue={role?.description} className="field" /></label>
  </>
}

function RoleDetail({ role, onDeleted }: { role: Role; onDeleted: () => void }) {
  const impact = useQuery({ queryKey: ['role-impact', role.id], queryFn: () => rolesApi.getImpact(role.id) })
  const users = useQuery({ queryKey: ['users'], queryFn: () => usersApi.list() as Promise<UserSummary[]> })
  const { save, busy, error } = useSave('roles', 'role-impact', 'users')
  const [userId, setUserId] = useState('')
  const [deleting, setDeleting] = useState(false)
  const data = impact.data
  const candidates = (users.data ?? []).filter(u => u.isActive && !u.roleIds.includes(role.id))
  const blocking = data?.secrets.filter(s => s.onlyRole) ?? []

  return <section className="space-y-8">
    <form className="space-y-4" onSubmit={e => { e.preventDefault(); const values = readRole(e.currentTarget); save(() => rolesApi.update(role.id, values)) }}>
      <h2 className="heading">{role.name}</h2>
      <ErrorBanner message={error} />
      <RoleFields role={role} />
      <button disabled={busy} className="btn">Save</button>
    </form>

    <div className="space-y-3">
      <h3 className="font-semibold">Members</h3>
      <ErrorBanner message={impact.isError ? 'Unable to load members.' : ''} />
      {!!data?.directoryGroups.length && <p className="hint">Also given to members of the directory group{data.directoryGroups.length === 1 ? '' : 's'} {data.directoryGroups.join(', ')}.</p>}
      {data?.users.length === 0 && <p className="hint">No members.</p>}
      {!!data?.users.length && <ul className="rows">
        {data.users.map(u => <li key={u.id} className="flex items-center justify-between px-4 py-2.5">
          {u.username}
          <button className="link" disabled={busy} onClick={() => save(() => usersApi.removeRole(u.id, role.id))}>Remove</button>
        </li>)}
      </ul>}
      {candidates.length > 0 && <div className="flex gap-2">
        <select aria-label="User to add" value={userId} onChange={e => setUserId(e.target.value)} className="field field-inline w-auto min-w-[11rem]">
          <option value="">Choose a user</option>
          {candidates.map(u => <option key={u.id} value={u.id}>{u.username}</option>)}
        </select>
        <button className="btn" disabled={busy || !userId}
          onClick={() => save(() => usersApi.assignRole(userId, role.id), { onSuccess: () => setUserId('') })}>Add member</button>
      </div>}
    </div>

    {!deleting && <button className="btn btn-danger" onClick={() => setDeleting(true)}>Delete role</button>}
    {deleting && data && <div role="group" aria-label="Delete role" className="notice space-y-3 border-destructive/40 bg-destructive/5">
      {blocking.length > 0 ? <>
        <p>This role can't be deleted yet. These secrets are restricted to it alone, and would open up to everyone with folder access:</p>
        <ul className="list-disc pl-5">{blocking.map(s => <li key={s.id}>
          {s.isDeleted ? `${s.name} (in the trash)` : <Link to={`/secrets/${s.id}`} className="link">{s.name}</Link>}
        </li>)}</ul>
        <p>Give another role access to them first.</p>
        <button className="btn" onClick={() => setDeleting(false)}>Close</button>
      </> : <>
        <p>Deleting <strong>{role.name}</strong> removes it from {count(data.users.length, 'user')}, {count(data.folderCount, 'folder')}, {count(data.secrets.length, 'secret')} and {count(data.directoryGroups.length, 'directory group')}. This can't be undone.</p>
        <div className="flex gap-2">
          <button disabled={busy} className="btn btn-danger" onClick={() => save(() => rolesApi.delete(role.id), { onSuccess: onDeleted })}>Delete role</button>
          <button className="btn" onClick={() => setDeleting(false)}>Cancel</button>
        </div>
      </>}
    </div>}
  </section>
}
