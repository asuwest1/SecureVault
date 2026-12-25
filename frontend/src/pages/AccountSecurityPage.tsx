import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { apiRequest, authApi, errorMessage, type ApiTokenScope } from '@/api'
import { CreateTokenForm } from '@/components/CreateTokenForm'
import { ChangePasswordForm } from '@/components/ChangePasswordForm'
import { MfaSetup } from '@/components/MfaSetup'
import { RecoveryCodes } from '@/components/RecoveryCodes'
import { useAuthStore } from '@/stores/authStore'

interface Token { id: string; name: string; isRevoked: boolean; scope: ApiTokenScope; expiresAt: string }
const scopes: Record<ApiTokenScope, string> = { Read: 'read', ReadWrite: 'read and change', Admin: 'everything' }
interface Profile { mfaEnabled: boolean; isLdapUser: boolean }

export function AccountSecurityPage() {
  const userId = useAuthStore(s => s.userId)
  const cache = useQueryClient()
  const [code, setCode] = useState('')
  const [recoveryCodes, setRecoveryCodes] = useState<string[]>([])
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  const profile = useQuery({ queryKey: ['profile', userId], queryFn: () => apiRequest<Profile>(`/users/${userId}`) })
  const mfaEnabled = profile.data?.mfaEnabled
  const remaining = useQuery({ queryKey: ['recovery-codes', userId], queryFn: () => authApi.countRecoveryCodes(), enabled: !!mfaEnabled })
  const tokens = useQuery({ queryKey: ['api-tokens', userId], queryFn: () => apiRequest<Token[]>(`/users/${userId}/api-tokens`) })

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true)
    setMessage('')
    try { await action() }
    catch (err) { setMessage(errorMessage(err, fallback)) }
    finally { setBusy(false) }
  }
  const onEnabled = (codes: string[]) => {
    setRecoveryCodes(codes)
    setMessage('MFA enabled. Other sessions have been signed out.')
  }
  const regenerate = () => run(async () => {
    setRecoveryCodes((await authApi.regenerateRecoveryCodes(code)).recoveryCodes)
    setCode(''); setMessage('Your old recovery codes no longer work.')
    await cache.invalidateQueries({ queryKey: ['recovery-codes', userId] })
  }, 'Unable to replace recovery codes. Check the code and try again.')
  const revoke = (id: string) => run(async () => {
    await apiRequest(`/users/${userId}/api-tokens/${id}`, { method: 'DELETE' })
    await cache.invalidateQueries({ queryKey: ['api-tokens', userId] })
  }, 'Unable to revoke token.')

  const codeReady = /^\d{6}$/.test(code)

  return <main className="max-w-xl mx-auto p-6 space-y-4">
    <Link to="/">← Vault</Link><h1 className="text-2xl">Account security</h1>
    {message && <p role="status">{message}</p>}

    {profile.data && <>
      <h2 className="text-lg font-semibold">Password</h2>
      {profile.data.isLdapUser
        ? <p>Your password is managed by your directory.</p>
        : <ChangePasswordForm onChanged={() => setMessage('Password changed. Other sessions have been signed out.')} />}
    </>}

    <h2 className="text-lg font-semibold">Authenticator app</h2>
    {profile.isError && <p role="alert">Unable to load MFA status.</p>}
    {recoveryCodes.length > 0 && <RecoveryCodes codes={recoveryCodes} onDone={() => { setRecoveryCodes([]); void cache.invalidateQueries({ queryKey: ['profile', userId] }) }} />}
    {mfaEnabled && recoveryCodes.length === 0 && <div className="space-y-3">
      <p>MFA is enabled.{remaining.data && ` ${remaining.data.remaining} recovery codes left.`}</p>
      <label className="block">To get new recovery codes, enter the current code from your app<input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" maxLength={6} autoComplete="one-time-code" className="block border p-2" /></label>
      <button disabled={busy || !codeReady} onClick={regenerate} className="border rounded p-2 disabled:opacity-50">Replace recovery codes</button>
    </div>}
    {profile.data && !mfaEnabled && recoveryCodes.length === 0 && <MfaSetup onEnabled={onEnabled} />}

    <h2 className="text-lg font-semibold">API tokens</h2>
    {userId && <CreateTokenForm userId={userId} />}
    {tokens.isError && <p role="alert">Unable to load tokens.</p>}
    {tokens.data?.length === 0 && <p>No API tokens.</p>}
    {tokens.data?.map(t => <div key={t.id} className="flex justify-between border rounded p-3">
      <span>{t.name} ({scopes[t.scope]}){t.isRevoked ? ' — revoked' : ` — ${new Date(t.expiresAt) < new Date() ? 'expired' : 'expires'} ${new Date(t.expiresAt).toLocaleDateString()}`}</span>
      {!t.isRevoked && <button disabled={busy} onClick={() => revoke(t.id)}>Revoke</button>}
    </div>)}
  </main>
}
