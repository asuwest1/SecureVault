import { Navigate, useNavigate } from 'react-router-dom'
import { AuthLayout } from '@/components/AuthLayout'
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

  return <AuthLayout dial={41} title="Choose a new password"
    description="An administrator reset your password. Enter the temporary one, then choose your own.">
    <ChangePasswordForm onChanged={() => navigate('/', { replace: true })} />
    <button onClick={() => logout()} className="link mt-6">Sign out</button>
  </AuthLayout>
}
