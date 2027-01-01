import { useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { apiRequest, errorMessage } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'

interface GroupMapping { id: string; groupName: string; roleId: string; roleName: string }
interface Settings { requireMfa: boolean; directoryEnabled: boolean; directoryGroups: GroupMapping[] }
interface Role { id: string; name: string }

const path = '/settings/sign-in'

export function SignInSettingsPage() {
  const cache = useQueryClient()
  const [error, setError] = useState('')
  const settings = useQuery({ queryKey: ['sign-in-settings'], queryFn: () => apiRequest<Settings>(path) })
  const roles = useQuery({ queryKey: ['roles'], queryFn: () => apiRequest<Role[]>('/roles') })

  const change = useMutation({
    mutationFn: (request: { path: string; method: string; body?: unknown }) =>
      apiRequest<unknown>(request.path, { method: request.method, body: request.body ? JSON.stringify(request.body) : undefined }),
    onMutate: () => setError(''),
    onError: err => setError(errorMessage(err, 'Unable to save this change.')),
    onSettled: () => cache.invalidateQueries({ queryKey: ['sign-in-settings'] }),
  })

  const toggleMfa = (requireMfa: boolean) => {
    if (requireMfa && !confirm('Require MFA for everyone? Users without it can do nothing else until they set it up.')) return
    change.mutate({ path, method: 'PUT', body: { requireMfa } })
  }
  const addGroup = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const element = event.currentTarget
    const form = new FormData(element)
    change.mutate(
      { path: `${path}/directory-groups`, method: 'POST', body: { groupName: form.get('groupName'), roleId: form.get('roleId') } },
      { onSuccess: () => element.reset() })
  }
  const removeGroup = (mapping: GroupMapping) => {
    if (!confirm(`Stop giving ${mapping.groupName} the ${mapping.roleName} role? Members with no other mapped group lose access.`)) return
    change.mutate({ path: `${path}/directory-groups/${mapping.id}`, method: 'DELETE' })
  }

  const data = settings.data
  return <Page title="Sign-in settings">
    <ErrorBanner message={error || (settings.isError ? 'Unable to load settings.' : '')} />
    {settings.isLoading && <p className="hint">Loading...</p>}

    {data && <section className="space-y-3">
      <h2 className="heading">Multi-factor authentication</h2>
      <label className="panel flex items-start gap-3 p-4 text-sm font-medium">
        <input type="checkbox" className="mt-0.5 shrink-0" checked={data.requireMfa} disabled={change.isPending} onChange={e => toggleMfa(e.target.checked)} />
        <span>Require MFA for everyone
          <span className="mt-1 block font-normal text-muted-foreground">Takes effect within 15 minutes for people already signed in. To require it for one person, use the Users page.</span>
        </span>
      </label>
    </section>}

    {data && <section className="space-y-3 pt-4 text-sm">
      <h2 className="heading">Directory groups</h2>
      {!data.directoryEnabled && <p>Directory sign-in is off. It is turned on in the server's configuration; see INSTALL.md.</p>}
      {data.directoryEnabled && <p>Members of these groups can sign in with their directory password, and get the role shown. Nested groups count.</p>}
      {data.directoryGroups.length > 0 && <ul className="rows">
        {data.directoryGroups.map(m => <li key={m.id} className="flex items-center justify-between gap-3 px-4 py-3">
          <span><strong>{m.groupName}</strong> → {m.roleName}</span>
          <button className="link" disabled={change.isPending} onClick={() => removeGroup(m)}>Remove</button>
        </li>)}
      </ul>}
      {data.directoryEnabled && data.directoryGroups.length === 0 && <p>No groups yet, so no directory user can sign in.</p>}
      {data.directoryEnabled && roles.data?.length === 0 && <p><Link to="/admin/roles" className="link">Create a role</Link> first.</p>}
      {data.directoryEnabled && !!roles.data?.length && <form onSubmit={addGroup} className="flex flex-wrap items-end gap-3">
        <label className="label">Group name<input name="groupName" required maxLength={256} className="field min-w-[14rem]" /></label>
        <label className="label">Role<select name="roleId" required className="field min-w-[14rem]">
          {roles.data.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
        </select></label>
        <button disabled={change.isPending} className="btn btn-primary h-10">Add group</button>
      </form>}
    </section>}
  </Page>
}
