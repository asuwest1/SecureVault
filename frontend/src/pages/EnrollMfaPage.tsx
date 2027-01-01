import { useState } from 'react'
import { Navigate } from 'react-router-dom'
import { AuthLayout } from '@/components/AuthLayout'
import { MfaSetup } from '@/components/MfaSetup'
import { RecoveryCodes } from '@/components/RecoveryCodes'
import { useAuth } from '@/hooks/useAuth'
import { useAuthStore } from '@/stores/authStore'

/** Shown where MFA is mandatory, until the user has set it up. */
export function EnrollMfaPage() {
  const { isAuthenticated, logout } = useAuth()
  const mustEnrollMfa = useAuthStore(s => s.mustEnrollMfa)
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  if (!isAuthenticated) return <Navigate to="/login" replace />
  // Stay until the codes have been saved: they cannot be shown again
  if (!mustEnrollMfa && recoveryCodes.length === 0) return <Navigate to="/" replace />

  return <AuthLayout dial={recoveryCodes.length > 0 ? 0 : 53} title="Set up multi-factor authentication"
    description={recoveryCodes.length > 0 ? undefined : 'Your organization requires MFA. You need an authenticator app, such as Microsoft Authenticator, to continue.'}>
    {recoveryCodes.length > 0
      ? <RecoveryCodes codes={recoveryCodes} onDone={() => setRecoveryCodes([])} />
      : <>
        <MfaSetup onEnabled={setRecoveryCodes} />
        <button onClick={() => logout()} className="link mt-6">Sign out</button>
      </>}
  </AuthLayout>
}
