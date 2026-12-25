import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { QRCodeSVG } from 'qrcode.react'
import { apiRequest, authApi, errorMessage } from '@/api'
import { ChangePasswordForm } from '@/components/ChangePasswordForm'
import { RecoveryCodes } from '@/components/RecoveryCodes'
import { decodeJwtPayload, useAuthStore } from '@/stores/authStore'

interface Token { id: string; name: string; isRevoked: boolean; expiresAt?: string }
interface Profile { mfaEnabled: boolean; isLdapUser: boolean }

export function AccountSecurityPage() {
  const userId = useAuthStore(s => s.userId)
  const cache = useQueryClient()
  const [uri, setUri] = useState('')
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
  const setup = () => run(async () => {
    setUri((await apiRequest<{ otpAuthUri: string }>('/auth/mfa/setup', { method: 'POST' })).otpAuthUri)
  }, 'Unable to start MFA setup.')
  const enable = () => run(async () => {
    const result = await authApi.enableMfa(code)
    const payload = decodeJwtPayload(result.accessToken)
    if (!payload) throw new Error('Invalid token')
    useAuthStore.getState().setAuth(result.accessToken, payload)
    setRecoveryCodes(result.recoveryCodes)
    setUri(''); setCode(''); setMessage('MFA enabled. Other sessions have been signed out.')
    await cache.invalidateQueries({ queryKey: ['profile', userId] })
  }, 'Unable to enable MFA. Check the code and try again.')
  const regenerate = () => run(async () => {
    setRecoveryCodes((await authApi.regenerateRecoveryCodes(code)).recoveryCodes)
    setCode(''); setMessage('Your old recovery codes no longer work.')
    await cache.invalidateQueries({ queryKey: ['recovery-codes', userId] })
  }, 'Unable to replace recovery codes. Check the code and try again.')
  const revoke = (id: string) => run(async () => {
    await apiRequest(`/users/${userId}/api-tokens/${id}`, { method: 'DELETE' })
    await cache.invalidateQueries({ queryKey: ['api-tokens', userId] })
  }, 'Unable to revoke token.')

  const codeInput = (label: string) => <label className="block">{label}<input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" maxLength={6} autoComplete="one-time-code" className="block border p-2" /></label>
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
    {recoveryCodes.length > 0 && <RecoveryCodes codes={recoveryCodes} onDone={() => setRecoveryCodes([])} />}
    {mfaEnabled && recoveryCodes.length === 0 && <div className="space-y-3">
      <p>MFA is enabled.{remaining.data && ` ${remaining.data.remaining} recovery codes left.`}</p>
      {codeInput('To get new recovery codes, enter the current code from your app')}
      <button disabled={busy || !codeReady} onClick={regenerate} className="border rounded p-2 disabled:opacity-50">Replace recovery codes</button>
    </div>}
    {profile.data && !mfaEnabled && !uri && <button disabled={busy} onClick={setup} className="border rounded p-2">Set up MFA</button>}
    {uri && <div className="space-y-3">
      <p>Scan this with your authenticator app:</p>
      <QRCodeSVG value={uri} size={192} marginSize={4} title="MFA setup QR code" />
      <p>Or add a time-based account manually with this setup key:</p>
      <code className="block break-all p-3 bg-muted">{new URL(uri).searchParams.get('secret')}</code>
      <p>Keep the QR code and key private.</p>
      {codeInput('6-digit code')}
      <button disabled={busy || !codeReady} onClick={enable} className="border rounded p-2 disabled:opacity-50">Enable MFA</button>
    </div>}

    <h2 className="text-lg font-semibold">API tokens</h2>
    {tokens.isError && <p role="alert">Unable to load tokens.</p>}
    {tokens.data?.length === 0 && <p>No API tokens.</p>}
    {tokens.data?.map(t => <div key={t.id} className="flex justify-between border rounded p-3">
      <span>{t.name}{t.isRevoked ? ' — revoked' : ''}</span>
      {!t.isRevoked && <button disabled={busy} onClick={() => revoke(t.id)}>Revoke</button>}
    </div>)}
  </main>
}
