import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Plus, UserX, UserCheck } from 'lucide-react'
import { errorMessage, usersApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { useAuthStore } from '@/stores/authStore'
import { copyWithAutoClear } from '@/utils/clipboard'

interface UserResponse {
  id: string
  username: string
  email: string
  isActive: boolean
  isSuperAdmin: boolean
  isLdapUser: boolean
  mfaEnabled: boolean
  createdAt: string
  roleIds: string[]
  lockedUntil?: string
  mustChangePassword: boolean
  requireMfa: boolean
}

export function AdminUsersPage() {
  const queryClient = useQueryClient()
  const currentUserId = useAuthStore((s) => s.userId)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [temporary, setTemporary] = useState<{ username: string; password: string } | null>(null)

  const { data: users, isLoading } = useQuery({
    queryKey: ['users'],
    queryFn: () => usersApi.list() as Promise<UserResponse[]>,
  })

  const toggleActiveMutation = useMutation({
    mutationFn: ({ id, isActive }: { id: string; isActive: boolean }) =>
      usersApi.update(id, { isActive }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['users'] }),
  })

  const accountAction = useMutation({
    mutationFn: (action: () => Promise<void>) => action(),
    onMutate: () => { setError(''); setNotice(''); setTemporary(null) },
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['users'] }),
    onError: (err) => setError(errorMessage(err, 'Unable to update this account.')),
  })
  const unlock = (user: UserResponse) => accountAction.mutate(async () => {
    await usersApi.unlock(user.id)
    setNotice(`${user.username} is unlocked.`)
  })
  const requireMfa = (user: UserResponse) => {
    if (!user.requireMfa && !confirm(`Require MFA for ${user.username}? They will be signed out.`)) return
    accountAction.mutate(async () => {
      await usersApi.update(user.id, { requireMfa: !user.requireMfa })
      setNotice(`MFA is ${user.requireMfa ? 'no longer individually ' : ''}required for ${user.username}.`)
    })
  }
  const resetPassword = (user: UserResponse) => {
    if (!confirm(`Reset ${user.username}'s password? They will be signed out and must choose a new one.`)) return
    accountAction.mutate(async () => {
      const { temporaryPassword } = await usersApi.resetPassword(user.id)
      setTemporary({ username: user.username, password: temporaryPassword })
    })
  }
  const resetMfa = (user: UserResponse) => {
    if (!confirm(`Remove MFA from ${user.username}? They will be signed out and their API tokens revoked.`)) return
    accountAction.mutate(async () => {
      await usersApi.resetMfa(user.id)
      setNotice(`MFA removed from ${user.username}. They can set it up again after signing in.`)
    })
  }

  return (
    <Page title="User Management" wide actions={<Link to="/admin/users/new" className="btn btn-primary"><Plus size={15} /> New User</Link>}>
      <ErrorBanner message={error} />
      {notice && <p role="status" className="notice">{notice}</p>}
      {temporary && (
        <div role="status" className="panel space-y-3 p-4 text-sm">
          <p>Temporary password for <strong>{temporary.username}</strong>. It won't be shown again:</p>
          <code className="code">{temporary.password}</code>
          <div className="flex gap-2">
            <button className="btn" onClick={() => copyWithAutoClear(temporary.password)}>Copy</button>
            <button className="btn" onClick={() => setTemporary(null)}>Done</button>
          </div>
        </div>
      )}

      {isLoading ? (
        <div className="hint">Loading...</div>
      ) : (
        <div className="panel relative overflow-x-auto">
          <table className="data-table">
            <thead>
              <tr>
                <th>Username</th>
                <th>Email</th>
                <th>Status</th>
                <th>Roles</th>
                <th>Auth</th>
                <th><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {users?.map((user) => (
                <tr key={user.id}>
                  <td className="font-medium">
                    {user.username}
                    {user.isSuperAdmin && (
                      <span className="chip ml-2 bg-primary/15 text-primary">
                        admin
                      </span>
                    )}
                  </td>
                  <td className="text-muted-foreground">{user.email}</td>
                  <td>
                    <span className={`chip ${
                      user.isActive
                        ? 'bg-success/15 text-success'
                        : 'bg-destructive/15 text-destructive'
                    }`}>
                      {user.isActive ? 'Active' : 'Inactive'}
                    </span>
                    {user.lockedUntil && <span className="chip ml-1.5 bg-warning/15 text-warning">Locked</span>}
                  </td>
                  <td className="whitespace-nowrap text-muted-foreground">
                    {user.roleIds.length} role{user.roleIds.length !== 1 ? 's' : ''}
                  </td>
                  <td className="text-muted-foreground">
                    {user.isLdapUser ? 'LDAP' : 'Local'}
                    {user.mfaEnabled && ' + MFA'}
                    {user.requireMfa && (user.mfaEnabled ? ' (required)' : ', MFA required')}
                  </td>
                  <td>
                    <div className="flex items-center justify-end gap-4 whitespace-nowrap">
                    {user.lockedUntil && (
                      <button className="link" disabled={accountAction.isPending} onClick={() => unlock(user)}>Unlock</button>
                    )}
                    {user.id !== currentUserId && (
                      <button className="link" disabled={accountAction.isPending} onClick={() => requireMfa(user)}>{user.requireMfa ? "Don't require MFA" : 'Require MFA'}</button>
                    )}
                    {user.id !== currentUserId && !user.isLdapUser && (
                      <button className="link" disabled={accountAction.isPending} onClick={() => resetPassword(user)}>Reset password</button>
                    )}
                    {user.id !== currentUserId && user.mfaEnabled && (
                      <button className="link" disabled={accountAction.isPending} onClick={() => resetMfa(user)}>Reset MFA</button>
                    )}
                    <button
                      onClick={() => toggleActiveMutation.mutate({
                        id: user.id,
                        isActive: !user.isActive
                      })}
                      className="rounded-sm text-muted-foreground hover:text-foreground"
                      title={user.isActive ? 'Deactivate' : 'Activate'}
                    >
                      {user.isActive ? <UserX size={16} /> : <UserCheck size={16} />}
                    </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Page>
  )
}
