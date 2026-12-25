import { useState } from 'react'
import { Navigate } from 'react-router-dom'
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

  return <main className="max-w-md mx-auto p-6 space-y-4">
    <h1 className="text-2xl font-semibold">Set up multi-factor authentication</h1>
    {recoveryCodes.length > 0
      ? <RecoveryCodes codes={recoveryCodes} onDone={() => setRecoveryCodes([])} />
      : <>
        <p>Your organization requires MFA. You need an authenticator app, such as Microsoft Authenticator, to continue.</p>
        <MfaSetup onEnabled={setRecoveryCodes} />
        <button onClick={() => logout()} className="text-sm text-muted-foreground hover:underline">Sign out</button>
      </>}
  </main>
}
