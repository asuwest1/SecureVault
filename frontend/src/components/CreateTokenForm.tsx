import { useState, type FormEvent } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { errorMessage, usersApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { copyWithAutoClear } from '@/utils/clipboard'

const inputClass = 'block border border-input rounded p-2 bg-background'
function dateFromNow(days: number) {
  const date = new Date()
  date.setDate(date.getDate() + days)
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
}

export function CreateTokenForm({ userId }: { userId: string }) {
  const cache = useQueryClient()
  const [created, setCreated] = useState<{ name: string; token: string } | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  const create = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const element = event.currentTarget
    const form = new FormData(element)
    const expires = String(form.get('expires'))
    setBusy(true)
    setError('')
    try {
      // The end of the chosen day, in the user's own time zone
      const expiresAt = expires ? new Date(`${expires}T23:59:59`).toISOString() : undefined
      const result = await usersApi.createApiToken(userId, { name: String(form.get('name')).trim(), expiresAt })
      setCreated({ name: result.name, token: result.token })
      element.reset()
      await cache.invalidateQueries({ queryKey: ['api-tokens', userId] })
    } catch (err) {
      setError(errorMessage(err, 'Unable to create the token.'))
    } finally {
      setBusy(false)
    }
  }

  return <div className="space-y-3">
    <ErrorBanner message={error} />
    {created && <div role="status" className="border border-border rounded p-4 space-y-2">
      <p>Token <strong>{created.name}</strong>. Copy it now; it won't be shown again:</p>
      <code className="block break-all p-2 bg-muted text-sm">{created.token}</code>
      <div className="flex gap-2">
        <button className="border rounded px-2 py-1" onClick={() => copyWithAutoClear(created.token)}>Copy</button>
        <button className="border rounded px-2 py-1" onClick={() => setCreated(null)}>Done</button>
      </div>
    </div>}
    <form onSubmit={create} className="flex flex-wrap items-end gap-3">
      <label className="block">Name<input name="name" required maxLength={100} pattern=".*\S.*" placeholder="e.g. build-server" className={inputClass} /></label>
      <label className="block">Expires<input name="expires" type="date" min={dateFromNow(0)} defaultValue={dateFromNow(90)} className={inputClass} /></label>
      <button disabled={busy} className="border rounded p-2 disabled:opacity-50">Create token</button>
    </form>
    <p className="text-sm text-muted-foreground">A token can do everything you can, without MFA. Clear the date for one that never expires.</p>
  </div>
}
