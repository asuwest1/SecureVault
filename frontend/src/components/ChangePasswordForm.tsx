import { useState, type FormEvent } from 'react'
import { authApi, errorMessage } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { decodeJwtPayload, useAuthStore } from '@/stores/authStore'

export function ChangePasswordForm({ onChanged }: { onChanged: () => void }) {
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const element = event.currentTarget
    const form = new FormData(element)
    const newPassword = String(form.get('newPassword'))
    if (newPassword !== form.get('confirmPassword')) {
      setError("New passwords don't match.")
      return
    }
    setSaving(true)
    setError('')
    try {
      const result = await authApi.changePassword(String(form.get('currentPassword')), newPassword)
      const payload = decodeJwtPayload(result.accessToken)
      if (!payload) throw new Error('Invalid token')
      useAuthStore.getState().setAuth(result.accessToken, payload)
      element.reset()
      onChanged()
    } catch (err) {
      setError(errorMessage(err, 'Unable to change password.'))
    } finally {
      setSaving(false)
    }
  }

  return <form onSubmit={save} className="max-w-sm space-y-4">
    <ErrorBanner message={error} />
    <label className="label">Current password<input name="currentPassword" type="password" required autoComplete="current-password" className="field" /></label>
    <label className="label">New password<input name="newPassword" type="password" required minLength={12} maxLength={256} autoComplete="new-password" className="field" /></label>
    <p className="hint">At least 12 characters, with upper and lower case letters, a digit and a special character.</p>
    <label className="label">Confirm new password<input name="confirmPassword" type="password" required autoComplete="new-password" className="field" /></label>
    <button disabled={saving} className="btn btn-primary">{saving ? 'Saving...' : 'Change password'}</button>
  </form>
}
