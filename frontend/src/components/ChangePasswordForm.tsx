import { useState, type FormEvent } from 'react'
import { authApi, errorMessage } from '@/api'
import { decodeJwtPayload, useAuthStore } from '@/stores/authStore'

const inputClass = 'block w-full border border-input rounded p-2 bg-background'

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

  return <form onSubmit={save} className="space-y-3">
    {error && <p role="alert" className="text-destructive">{error}</p>}
    <label className="block">Current password<input name="currentPassword" type="password" required autoComplete="current-password" className={inputClass} /></label>
    <label className="block">New password<input name="newPassword" type="password" required minLength={12} maxLength={256} autoComplete="new-password" className={inputClass} /></label>
    <p className="text-sm text-muted-foreground">At least 12 characters, with upper and lower case letters, a digit and a special character.</p>
    <label className="block">Confirm new password<input name="confirmPassword" type="password" required autoComplete="new-password" className={inputClass} /></label>
    <button disabled={saving} className="px-4 py-2 rounded bg-primary text-primary-foreground disabled:opacity-50">{saving ? 'Saving...' : 'Change password'}</button>
  </form>
}
