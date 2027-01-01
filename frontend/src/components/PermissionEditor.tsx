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
    {entries.length > 0 && <div className="panel relative overflow-x-auto">
      <table className="data-table">
        <thead><tr>
          <th>Role</th>
          {names.map(n => <th key={n} className="text-center">{n}</th>)}
          <th><span className="sr-only">Actions</span></th>
        </tr></thead>
        <tbody>{entries.map(entry => {
          const mask = parsePermissions(entry.permissions)
          return <tr key={entry.roleId}>
            <td className="font-medium">{entry.roleName}</td>
            {names.map(n => <td key={n} className="text-center">
              <input type="checkbox" aria-label={`${entry.roleName}: ${n}`} disabled={busy}
                checked={(mask & Permission[n]) !== 0} onChange={() => onSet(entry.roleId, mask ^ Permission[n])} />
            </td>)}
            <td className="text-right"><button className="link" disabled={busy} onClick={() => onRemove(entry)}>Remove</button></td>
          </tr>
        })}</tbody>
      </table>
    </div>}
    {roles.length === 0 && <p className="hint">No roles exist yet. Create one under Roles first.</p>}
    {available.length > 0 && <div className="flex gap-2">
      <select aria-label="Role to add" value={selected} onChange={e => setRoleId(e.target.value)} className="field field-inline w-auto min-w-[11rem]">
        <option value="">Choose a role</option>
        {available.map(r => <option key={r.id} value={r.id}>{r.name}</option>)}
      </select>
      <button disabled={busy || !selected} onClick={() => onSet(selected, Permission.View)} className="btn">Add with View</button>
    </div>}
  </div>
}
