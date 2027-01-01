import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { useAuth } from '@/hooks/useAuth'
import { ApiError, authApi } from '@/api'
import { AuthLayout } from '@/components/AuthLayout'
import { ErrorBanner } from '@/components/ErrorBanner'
import { decodeJwtPayload, useAuthStore } from '@/stores/authStore'
import { useNavigate } from 'react-router-dom'

const loginSchema = z.object({
  username: z.string().min(1, 'Username is required').max(100),
  password: z.string().min(1, 'Password is required'),
})

const mfaSchema = z.object({
  code: z.string().trim().regex(/^(\d{6}|([0-9a-f]{4}[- ]?){3}[0-9a-f]{4})$/i, 'Enter a 6-digit code or a recovery code'),
})

type LoginForm = z.infer<typeof loginSchema>
type MfaForm = z.infer<typeof mfaSchema>

export function LoginPage() {
  const [mfaRequired, setMfaRequired] = useState(false)
  const [mfaToken, setMfaToken] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const { login } = useAuth()
  const store = useAuthStore()
  const navigate = useNavigate()

  const loginForm = useForm<LoginForm>({ resolver: zodResolver(loginSchema) })
  const mfaForm = useForm<MfaForm>({ resolver: zodResolver(mfaSchema) })

  const onLogin = async (data: LoginForm) => {
    setError(null)
    try {
      const result = await login(data.username, data.password)
      if (result.mfaRequired && result.mfaToken) {
        setMfaRequired(true)
        setMfaToken(result.mfaToken)
      }
    } catch (err) {
      setError(err instanceof ApiError && err.status === 503
        ? 'The company directory is unavailable. Try again shortly, or use a local account.'
        : 'Invalid credentials.')
    }
  }

  const onMfaVerify = async (data: MfaForm) => {
    if (!mfaToken) return
    setError(null)
    try {
      const result = await authApi.verifyMfa(mfaToken, data.code)
      const payload = decodeJwtPayload(result.accessToken)
      if (payload) {
        store.setAuth(result.accessToken, payload)
        navigate('/')
      }
    } catch {
      setError('Invalid MFA code.')
    }
  }

  return (
    <AuthLayout dial={mfaRequired ? 62 : 24} title={mfaRequired ? 'Enter your MFA code' : 'Sign in to your vault'}>
      {error && <div className="mb-5"><ErrorBanner message={error} /></div>}

      {!mfaRequired ? (
        <form onSubmit={loginForm.handleSubmit(onLogin)} className="space-y-5">
          <div>
            <label htmlFor="username" className="label">
              Username
            </label>
            <input
              id="username"
              type="text"
              autoComplete="username"
              className="field"
              {...loginForm.register('username')}
            />
            {loginForm.formState.errors.username && (
              <p className="field-error">
                {loginForm.formState.errors.username.message}
              </p>
            )}
          </div>

          <div>
            <label htmlFor="password" className="label">
              Password
            </label>
            <input
              id="password"
              type="password"
              autoComplete="current-password"
              className="field"
              {...loginForm.register('password')}
            />
            {loginForm.formState.errors.password && (
              <p className="field-error">
                {loginForm.formState.errors.password.message}
              </p>
            )}
          </div>

          <button
            type="submit"
            disabled={loginForm.formState.isSubmitting}
            className="btn btn-primary h-10 w-full"
          >
            {loginForm.formState.isSubmitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>
      ) : (
        <form onSubmit={mfaForm.handleSubmit(onMfaVerify)} className="space-y-5">
          <div>
            <label htmlFor="code" className="label">
              Code from your app, or a recovery code
            </label>
            <input
              id="code"
              type="text"
              autoComplete="one-time-code"
              maxLength={24}
              className="field text-center font-mono"
              {...mfaForm.register('code')}
            />
            {mfaForm.formState.errors.code && (
              <p className="field-error">
                {mfaForm.formState.errors.code.message}
              </p>
            )}
          </div>

          <button
            type="submit"
            disabled={mfaForm.formState.isSubmitting}
            className="btn btn-primary h-10 w-full"
          >
            {mfaForm.formState.isSubmitting ? 'Verifying...' : 'Verify'}
          </button>

          <button
            type="button"
            onClick={() => { setMfaRequired(false); setMfaToken(null) }}
            className="link mx-auto block"
          >
            Back to login
          </button>
        </form>
      )}
    </AuthLayout>
  )
}
