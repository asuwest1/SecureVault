import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { rolesApi, usersApi, type Role, type UserSummary } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { useSave } from '@/hooks/useSave'

const inputClass = 'block w-full border border-input rounded p-2 bg-background text-sm'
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

  return <main className="max-w-4xl mx-auto p-6 space-y-4">
    <Link to="/">← Vault</Link><h1 className="text-2xl">Roles</h1>
    <p className="text-muted-foreground">Roles decide what people can do. Give a role access under <Link to="/admin/folders" className="underline">Folders</Link>, or on a single secret's page.</p>
    <ErrorBanner message={error} />
    {roles.isError && <p role="alert">Unable to load roles.</p>}
    <div className="grid gap-6 md:grid-cols-2">
      <section className="space-y-4">
        {roles.data?.length === 0 && <p>No roles yet.</p>}
        {!!roles.data?.length && <ul className="border border-border rounded divide-y divide-border">
          {roles.data.map(r => <li key={r.id}>
            <button onClick={() => { setSelectedId(r.id); clearError() }} aria-current={r.id === selectedId}
              className={`w-full text-left p-3 text-sm hover:bg-accent ${r.id === selectedId ? 'bg-accent' : ''}`}>
              <span className="font-medium">{r.name}</span> <span className="text-muted-foreground">{count(r.memberCount, 'member')}</span>
              {r.description && <span className="block text-muted-foreground">{r.description}</span>}
            </button>
          </li>)}
        </ul>}
        <form onSubmit={create} className="space-y-2 border border-border rounded p-3">
          <h2 className="font-semibold">New role</h2>
          <RoleFields />
          <button disabled={busy} className="px-4 py-2 rounded bg-primary text-primary-foreground text-sm disabled:opacity-50">Create role</button>
        </form>
      </section>
      {selected && <RoleDetail key={selected.id} role={selected} onDeleted={() => setSelectedId(undefined)} />}
    </div>
  </main>
}

function readRole(form: HTMLFormElement) {
  const data = new FormData(form)
  return { name: String(data.get('name')).trim(), description: String(data.get('description')).trim() }
}

function RoleFields({ role }: { role?: Role }) {
  return <>
    <label className="block text-sm">Name<input name="name" required maxLength={100} pattern=".*\S.*" defaultValue={role?.name} className={inputClass} /></label>
    <label className="block text-sm">Description<input name="description" maxLength={500} defaultValue={role?.description} className={inputClass} /></label>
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

  return <section className="space-y-5">
    <form className="space-y-2" onSubmit={e => { e.preventDefault(); const values = readRole(e.currentTarget); save(() => rolesApi.update(role.id, values)) }}>
      <h2 className="text-lg font-semibold">{role.name}</h2>
      <ErrorBanner message={error} />
      <RoleFields role={role} />
      <button disabled={busy} className="border rounded px-3 py-2 text-sm">Save</button>
    </form>

    <div className="space-y-2">
      <h3 className="font-semibold">Members</h3>
      {impact.isError && <p role="alert">Unable to load members.</p>}
      {!!data?.directoryGroups.length && <p className="text-sm text-muted-foreground">Also given to members of the directory group{data.directoryGroups.length === 1 ? '' : 's'} {data.directoryGroups.join(', ')}.</p>}
      {data?.users.length === 0 && <p className="text-sm">No members.</p>}
      {!!data?.users.length && <ul className="border border-border rounded divide-y divide-border text-sm">
        {data.users.map(u => <li key={u.id} className="flex justify-between p-2">
          {u.username}
          <button className="hover:underline" disabled={busy} onClick={() => save(() => usersApi.removeRole(u.id, role.id))}>Remove</button>
        </li>)}
      </ul>}
      {candidates.length > 0 && <div className="flex gap-2">
        <select aria-label="User to add" value={userId} onChange={e => setUserId(e.target.value)} className="border border-input rounded p-2 bg-background text-sm">
          <option value="">Choose a user</option>
          {candidates.map(u => <option key={u.id} value={u.id}>{u.username}</option>)}
        </select>
        <button className="border rounded px-3 text-sm disabled:opacity-50" disabled={busy || !userId}
          onClick={() => save(() => usersApi.assignRole(userId, role.id), { onSuccess: () => setUserId('') })}>Add member</button>
      </div>}
    </div>

    {!deleting && <button className="text-sm text-destructive hover:underline" onClick={() => setDeleting(true)}>Delete role</button>}
    {deleting && data && <div role="group" aria-label="Delete role" className="border border-destructive rounded p-3 space-y-2 text-sm">
      {blocking.length > 0 ? <>
        <p>This role can't be deleted yet. These secrets are restricted to it alone, and would open up to everyone with folder access:</p>
        <ul className="list-disc pl-5">{blocking.map(s => <li key={s.id}>
          {s.isDeleted ? `${s.name} (in the trash)` : <Link to={`/secrets/${s.id}`} className="underline">{s.name}</Link>}
        </li>)}</ul>
        <p>Give another role access to them first.</p>
        <button className="border rounded px-3 py-1" onClick={() => setDeleting(false)}>Close</button>
      </> : <>
        <p>Deleting <strong>{role.name}</strong> removes it from {count(data.users.length, 'user')}, {count(data.folderCount, 'folder')}, {count(data.secrets.length, 'secret')} and {count(data.directoryGroups.length, 'directory group')}. This can't be undone.</p>
        <div className="flex gap-2">
          <button disabled={busy} className="border border-destructive text-destructive rounded px-3 py-1" onClick={() => save(() => rolesApi.delete(role.id), { onSuccess: onDeleted })}>Delete role</button>
          <button className="border rounded px-3 py-1" onClick={() => setDeleting(false)}>Cancel</button>
        </div>
      </>}
    </div>}
  </section>
}
