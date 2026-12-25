import { useState } from 'react'
import { Permission, parsePermissions, type PermissionName } from '@/utils/permissions'
import type { AclEntry, Role } from '@/api'

interface Props {
  entries: AclEntry[]
  roles: Role[]
  names: PermissionName[]
  busy: boolean
  onSet: (roleId: string, permissions: number) => void
  onRemove: (entry: AclEntry) => void
}

/** Role-by-permission grid. Each change is saved straight away. */
export function PermissionEditor({ entries, roles, names, busy, onSet, onRemove }: Props) {
  const [roleId, setRoleId] = useState('')
  const available = roles.filter(r => !entries.some(e => e.roleId === r.id))
  const selected = available.some(r => r.id === roleId) ? roleId : ''

  return <div className="space-y-3">
    {entries.length > 0 && <div className="border border-border rounded overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="bg-muted"><tr>
          <th className="p-2 text-left font-medium">Role</th>
          {names.map(n => <th key={n} className="p-2 font-medium">{n}</th>)}
          <th className="p-2"><span className="sr-only">Actions</span></th>
        </tr></thead>
        <tbody className="divide-y divide-border">{entries.map(entry => {
          const mask = parsePermissions(entry.permissions)
          return <tr key={entry.roleId}>
            <td className="p-2">{entry.roleName}</td>
            {names.map(n => <td key={n} className="p-2 text-center">
              <input type="checkbox" aria-label={`${entry.roleName}: ${n}`} disabled={busy}
                checked={(mask & Permission[n]) !== 0} onChange={() => onSet(entry.roleId, mask ^ Permission[n])} />
            </td>)}
            <td className="p-2 text-right"><button className="hover:underline" disabled={busy} onClick={() => onRemove(entry)}>Remove</button></td>
          </tr>
        })}</tbody>
      </table>
    </div>}
    {roles.length === 0 && <p className="text-sm">No roles exist yet. Create one under Roles first.</p>}
    {available.length > 0 && <div className="flex gap-2">
      <select aria-label="Role to add" value={selected} onChange={e => setRoleId(e.target.value)} className="border border-input rounded p-2 bg-background text-sm">
        <option value="">Choose a role</option>
        {available.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
      </select>
      <button disabled={busy || !selected} onClick={() => onSet(selected, Permission.View)} className="border rounded px-3 text-sm disabled:opacity-50">Add with View</button>
    </div>}
  </div>
}
