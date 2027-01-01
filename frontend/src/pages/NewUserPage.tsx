import { useState, type FormEvent } from 'react'
import { useNavigate } from 'react-router-dom'
import { useQueryClient } from '@tanstack/react-query'
import { errorMessage, usersApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'

export function NewUserPage() {
  const navigate = useNavigate()
  const cache = useQueryClient()
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const save = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    setSaving(true)
    try {
      await usersApi.create({ username: form.get('username'), email: form.get('email'), password: form.get('password'), isSuperAdmin: form.has('admin') })
      await cache.invalidateQueries({ queryKey: ['users'] })
      navigate('/admin/users')
    } catch (err) { setError(errorMessage(err, 'Unable to create user. Check that the username and email are unique.')) }
    finally { setSaving(false) }
  }
  return <Page title="New user" back={{ to: '/admin/users', label: 'All users' }}>
    <ErrorBanner message={error} />
    <form onSubmit={save} className="max-w-md space-y-5">
      <label className="label">Username<input name="username" required maxLength={100} className="field" /></label>
      <label className="label">Email<input name="email" type="email" required className="field" /></label>
      <label className="label">Password<input name="password" type="password" autoComplete="new-password" required minLength={12} className="field" /></label>
      <label className="flex items-center gap-2.5 text-sm font-medium"><input name="admin" type="checkbox" /> Super administrator</label>
      <button disabled={saving} className="btn btn-primary">{saving ? 'Creating...' : 'Create user'}</button>
    </form>
  </Page>
}
