import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { ArrowLeft, Plus, UserX, UserCheck } from 'lucide-react'
import { errorMessage, usersApi } from '@/api'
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
    <div className="min-h-screen bg-background">
      <div className="max-w-5xl mx-auto p-6">
        <div className="flex items-center gap-3 mb-6">
          <Link to="/" className="text-muted-foreground hover:text-foreground">
            <ArrowLeft size={20} />
          </Link>
          <h1 className="text-xl font-semibold">User Management</h1>
          <div className="ml-auto">
            <Link to="/admin/users/new"
              className="flex items-center gap-1.5 px-3 py-1.5 bg-primary text-primary-foreground
                         rounded text-sm font-medium hover:bg-primary/90">
              <Plus size={14} /> New User
            </Link>
          </div>
        </div>

        {error && <p role="alert" className="mb-4 p-3 rounded bg-destructive/10 text-destructive text-sm">{error}</p>}
        {notice && <p role="status" className="mb-4 p-3 rounded bg-muted text-sm">{notice}</p>}
        {temporary && (
          <div role="status" className="mb-4 p-4 rounded border border-border space-y-2 text-sm">
            <p>Temporary password for <strong>{temporary.username}</strong>. It won't be shown again:</p>
            <code className="block p-2 bg-muted font-mono">{temporary.password}</code>
            <div className="flex gap-2">
              <button className="border rounded px-2 py-1" onClick={() => copyWithAutoClear(temporary.password)}>Copy</button>
              <button className="border rounded px-2 py-1" onClick={() => setTemporary(null)}>Done</button>
            </div>
          </div>
        )}

        {isLoading ? (
          <div className="text-center text-muted-foreground py-8">Loading...</div>
        ) : (
          <div className="rounded-lg border border-border overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-muted">
                <tr>
                  <th className="px-4 py-3 text-left font-medium text-muted-foreground">Username</th>
                  <th className="px-4 py-3 text-left font-medium text-muted-foreground">Email</th>
                  <th className="px-4 py-3 text-left font-medium text-muted-foreground">Status</th>
                  <th className="px-4 py-3 text-left font-medium text-muted-foreground">Roles</th>
                  <th className="px-4 py-3 text-left font-medium text-muted-foreground">Auth</th>
                  <th className="px-4 py-3"></th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {users?.map((user) => (
                  <tr key={user.id} className="hover:bg-muted/50">
                    <td className="px-4 py-3 font-medium">
                      {user.username}
                      {user.isSuperAdmin && (
                        <span className="ml-1.5 text-xs bg-amber-100 text-amber-800 px-1 rounded">
                          admin
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 text-muted-foreground">{user.email}</td>
                    <td className="px-4 py-3">
                      <span className={`text-xs px-2 py-0.5 rounded-full ${
                        user.isActive
                          ? 'bg-green-100 text-green-800'
                          : 'bg-red-100 text-red-800'
                      }`}>
                        {user.isActive ? 'Active' : 'Inactive'}
                      </span>
                      {user.lockedUntil && <span className="ml-1 text-xs px-2 py-0.5 rounded-full bg-amber-100 text-amber-800">Locked</span>}
                    </td>
                    <td className="px-4 py-3 text-muted-foreground text-xs">
                      {user.roleIds.length} role{user.roleIds.length !== 1 ? 's' : ''}
                    </td>
                    <td className="px-4 py-3 text-xs text-muted-foreground">
                      {user.isLdapUser ? 'LDAP' : 'Local'}
                      {user.mfaEnabled && ' + MFA'}
                      {user.requireMfa && (user.mfaEnabled ? ' (required)' : ', MFA required')}
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex items-center justify-end gap-3 text-xs whitespace-nowrap">
                      {user.lockedUntil && (
                        <button className="hover:underline" disabled={accountAction.isPending} onClick={() => unlock(user)}>Unlock</button>
                      )}
                      {user.id !== currentUserId && (
                        <button className="hover:underline" disabled={accountAction.isPending} onClick={() => requireMfa(user)}>{user.requireMfa ? "Don't require MFA" : 'Require MFA'}</button>
                      )}
                      {user.id !== currentUserId && !user.isLdapUser && (
                        <button className="hover:underline" disabled={accountAction.isPending} onClick={() => resetPassword(user)}>Reset password</button>
                      )}
                      {user.id !== currentUserId && user.mfaEnabled && (
                        <button className="hover:underline" disabled={accountAction.isPending} onClick={() => resetMfa(user)}>Reset MFA</button>
                      )}
                      <button
                        onClick={() => toggleActiveMutation.mutate({
                          id: user.id,
                          isActive: !user.isActive
                        })}
                        className="text-muted-foreground hover:text-foreground"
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
      </div>
    </div>
  )
}
