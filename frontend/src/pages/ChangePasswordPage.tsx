import { Navigate, useNavigate } from 'react-router-dom'
import { ChangePasswordForm } from '@/components/ChangePasswordForm'
import { useAuth } from '@/hooks/useAuth'
import { useAuthStore } from '@/stores/authStore'

/** Shown after an administrator's reset, until the user picks their own password. */
export function ChangePasswordPage() {
  const { isAuthenticated, logout } = useAuth()
  const mustChangePassword = useAuthStore(s => s.mustChangePassword)
  const navigate = useNavigate()
  if (!isAuthenticated) return <Navigate to="/login" replace />
  if (!mustChangePassword) return <Navigate to="/" replace />

  return <main className="max-w-sm mx-auto p-6 space-y-4">
    <h1 className="text-2xl font-semibold">Choose a new password</h1>
    <p>An administrator reset your password. Enter the temporary one, then choose your own.</p>
    <ChangePasswordForm onChanged={() => navigate('/', { replace: true })} />
    <button onClick={() => logout()} className="text-sm text-muted-foreground hover:underline">Sign out</button>
  </main>
}
