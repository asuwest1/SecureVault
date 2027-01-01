import { useState, type ReactNode } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { apiRequest, authApi, errorMessage, type ApiTokenScope } from '@/api'
import { CreateTokenForm } from '@/components/CreateTokenForm'
import { ChangePasswordForm } from '@/components/ChangePasswordForm'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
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

  return <Page title="Account security">
    {message && <p role="status" className="notice">{message}</p>}

    {profile.data && <Section title="Password">
      {profile.data.isLdapUser
        ? <p className="text-sm">Your password is managed by your directory.</p>
        : <ChangePasswordForm onChanged={() => setMessage('Password changed. Other sessions have been signed out.')} />}
    </Section>}

    <Section title="Authenticator app">
    <ErrorBanner message={profile.isError ? 'Unable to load MFA status.' : ''} />
    {recoveryCodes.length > 0 && <RecoveryCodes codes={recoveryCodes} onDone={() => { setRecoveryCodes([]); void cache.invalidateQueries({ queryKey: ['profile', userId] }) }} />}
    {mfaEnabled && recoveryCodes.length === 0 && <div className="space-y-4 text-sm">
      <p>MFA is enabled.{remaining.data && ` ${remaining.data.remaining} recovery codes left.`}</p>
      <label className="label">To get new recovery codes, enter the current code from your app<input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" maxLength={6} autoComplete="one-time-code" className="field max-w-[12rem] text-center font-mono" /></label>
      <button disabled={busy || !codeReady} onClick={regenerate} className="btn">Replace recovery codes</button>
    </div>}
    {profile.data && !mfaEnabled && recoveryCodes.length === 0 && <MfaSetup onEnabled={onEnabled} />}
    </Section>

    <Section title="API tokens">
    {userId && <CreateTokenForm userId={userId} />}
    <ErrorBanner message={tokens.isError ? 'Unable to load tokens.' : ''} />
    {tokens.data?.length === 0 && <p className="hint">No API tokens.</p>}
    {!!tokens.data?.length && <div className="rows">{tokens.data.map(t => <div key={t.id} className="flex items-center justify-between gap-3 px-4 py-3">
      <span>{t.name} ({scopes[t.scope]}){t.isRevoked ? ' — revoked' : ` — ${new Date(t.expiresAt) < new Date() ? 'expired' : 'expires'} ${new Date(t.expiresAt).toLocaleDateString()}`}</span>
      {!t.isRevoked && <button disabled={busy} className="link link-danger" onClick={() => revoke(t.id)}>Revoke</button>}
    </div>)}</div>}
    </Section>
  </Page>
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return <section className="space-y-4 border-t border-border pt-6 first:border-0 first:pt-0">
    <h2 className="heading">{title}</h2>
    {children}
  </section>
}
