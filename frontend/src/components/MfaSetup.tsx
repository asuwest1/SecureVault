import { useState } from 'react'
import { flushSync } from 'react-dom'
import { QRCodeSVG } from 'qrcode.react'
import { apiRequest, authApi, errorMessage } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { decodeJwtPayload, useAuthStore } from '@/stores/authStore'

/** Walks through adding an authenticator app, then hands over the new recovery codes. */
export function MfaSetup({ onEnabled }: { onEnabled: (recoveryCodes: string[]) => void }) {
  const [uri, setUri] = useState('')
  const [code, setCode] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const run = async (action: () => Promise<void>, fallback: string) => {
    setBusy(true)
    setError('')
    try { await action() }
    catch (err) { setError(errorMessage(err, fallback)) }
    finally { setBusy(false) }
  }
  const setup = () => run(async () => {
    setUri((await apiRequest<{ otpAuthUri: string }>('/auth/mfa/setup', { method: 'POST' })).otpAuthUri)
  }, 'Unable to start MFA setup.')
  const enable = () => run(async () => {
    const result = await authApi.enableMfa(code)
    const payload = decodeJwtPayload(result.accessToken)
    if (!payload) throw new Error('Invalid token')
    // Render the codes before the new token lands: it lifts the enrollment requirement,
    // and the page would otherwise redirect without ever showing them
    flushSync(() => onEnabled(result.recoveryCodes))
    useAuthStore.getState().setAuth(result.accessToken, payload)
  }, 'Unable to enable MFA. Check the code and try again.')

  return <div className="space-y-4 text-sm">
    <ErrorBanner message={error} />
    {!uri && <button disabled={busy} onClick={setup} className="btn btn-primary">Set up MFA</button>}
    {uri && <>
      <p>Scan this with your authenticator app:</p>
      <QRCodeSVG value={uri} size={192} marginSize={4} className="rounded-lg" title="MFA setup QR code" />
      <p>Or add a time-based account manually with this setup key:</p>
      <code className="code">{new URL(uri).searchParams.get('secret')}</code>
      <p className="hint">Keep the QR code and key private.</p>
      <label className="label max-w-[12rem]">6-digit code<input value={code} onChange={e => setCode(e.target.value)} inputMode="numeric" maxLength={6} autoComplete="one-time-code" className="field text-center font-mono" /></label>
      <button disabled={busy || !/^\d{6}$/.test(code)} onClick={enable} className="btn btn-primary">Enable MFA</button>
    </>}
  </div>
}
