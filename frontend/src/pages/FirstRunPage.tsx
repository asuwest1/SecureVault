import { useState } from 'react'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { CheckCircle } from 'lucide-react'
import { useNavigate } from 'react-router-dom'
import { AuthLayout } from '@/components/AuthLayout'
import { ErrorBanner } from '@/components/ErrorBanner'

const initSchema = z.object({
  adminUsername: z.string().min(3, 'At least 3 characters').max(100, 'At most 100 characters'),
  adminEmail: z.string().email('Enter a valid email address'),
  adminPassword: z.string()
    .min(12, 'At least 12 characters')
    .regex(/[A-Z]/, 'Must contain uppercase')
    .regex(/[a-z]/, 'Must contain lowercase')
    .regex(/[0-9]/, 'Must contain digit')
    .regex(/[^A-Za-z0-9]/, 'Must contain special character'),
  confirmPassword: z.string(),
}).refine((d) => d.adminPassword === d.confirmPassword, {
  message: "Passwords don't match",
  path: ['confirmPassword'],
})

type InitForm = z.infer<typeof initSchema>

const STEPS = ['Welcome', 'Credentials', 'Review', 'Done']

export function FirstRunPage() {
  const [step, setStep] = useState(0)
  const [error, setError] = useState<string | null>(null)
  const [isSubmitting, setIsSubmitting] = useState(false)
  const navigate = useNavigate()

  const form = useForm<InitForm>({
    resolver: zodResolver(initSchema),
  })

  const onSubmit = async (data: InitForm) => {
    setIsSubmitting(true)
    setError(null)
    try {
      const res = await fetch('/api/v1/setup/initialize', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          adminUsername: data.adminUsername,
          adminEmail: data.adminEmail,
          adminPassword: data.adminPassword,
        }),
      })

      if (!res.ok) {
        const err = await res.json()
        throw new Error(err.error ?? 'Initialization failed')
      }

      setStep(3)  // Success step
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Initialization failed')
    } finally {
      setIsSubmitting(false)
    }
  }

  return (
    <AuthLayout dial={[8, 35, 71, 0][step]} title="SecureVault Setup" description="First-time configuration wizard">
      <ol className="mb-8 grid grid-cols-4 gap-2" aria-label="Steps">
        {STEPS.map((s, i) => (
          <li key={s} aria-current={i === step ? 'step' : undefined}
            className={`border-t-2 pt-2 text-xs ${i <= step ? 'border-primary' : 'border-border'} ${i === step ? 'font-semibold' : 'text-muted-foreground'}`}>
            {s}
          </li>
        ))}
      </ol>

      {error && <div className="mb-5"><ErrorBanner message={error} /></div>}

      {step === 0 && (
        <div className="space-y-4">
          <h2 className="heading">Welcome to SecureVault</h2>
          <p className="hint">
            This wizard creates the initial Super Admin account.
          </p>
          <div className="notice border-warning/35 bg-warning/10">
            <strong className="text-warning">Prerequisite:</strong> The Master Encryption Key and JWT
            signing key must already be provisioned by your operator (see
            the installation guide). They are loaded by the application at
            startup and are not configured here.
          </div>
          <button
            onClick={() => setStep(1)}
            className="btn btn-primary h-10 w-full"
          >
            Begin Setup
          </button>
        </div>
      )}

      {step === 1 && (
        <form className="space-y-4">
          <h2 className="heading">Administrator Account</h2>
          <div>
            <label htmlFor="adminUsername" className="label">Username</label>
            <input id="adminUsername" type="text" className="field" {...form.register('adminUsername')} />
            {form.formState.errors.adminUsername && (
              <p className="field-error">
                {form.formState.errors.adminUsername.message}
              </p>
            )}
          </div>
          <div>
            <label htmlFor="adminEmail" className="label">Email</label>
            <input id="adminEmail" type="email" className="field" {...form.register('adminEmail')} />
          </div>
          <div>
            <label htmlFor="adminPassword" className="label">Password</label>
            <input id="adminPassword" type="password" className="field" {...form.register('adminPassword')} />
            {form.formState.errors.adminPassword && (
              <p className="field-error">
                {form.formState.errors.adminPassword.message}
              </p>
            )}
          </div>
          <div>
            <label htmlFor="confirmPassword" className="label">Confirm Password</label>
            <input id="confirmPassword" type="password" className="field" {...form.register('confirmPassword')} />
            {form.formState.errors.confirmPassword && (
              <p className="field-error">
                {form.formState.errors.confirmPassword.message}
              </p>
            )}
          </div>
          <div className="flex gap-3">
            <button type="button" onClick={() => setStep(0)}
                    className="btn h-10 flex-1">
              Back
            </button>
            <button type="button"
                    onClick={() => form.trigger(['adminUsername', 'adminEmail', 'adminPassword', 'confirmPassword'])
                      .then((valid) => { if (valid) setStep(2) })}
                    className="btn btn-primary h-10 flex-1">
              Next
            </button>
          </div>
        </form>
      )}

      {step === 2 && (
        <div className="space-y-4">
          <h2 className="heading">Review Configuration</h2>
          <dl className="rows">
            <div className="flex justify-between gap-4 px-4 py-3">
              <dt className="text-muted-foreground">Admin Username</dt>
              <dd className="font-medium">{form.getValues('adminUsername')}</dd>
            </div>
            <div className="flex justify-between gap-4 px-4 py-3">
              <dt className="text-muted-foreground">Admin Email</dt>
              <dd className="font-medium">{form.getValues('adminEmail')}</dd>
            </div>
          </dl>
          <div className="flex gap-3">
            <button onClick={() => setStep(1)}
                    className="btn h-10 flex-1">
              Back
            </button>
            <button
              onClick={form.handleSubmit(onSubmit)}
              disabled={isSubmitting}
              className="btn btn-primary h-10 flex-1"
            >
              {isSubmitting ? 'Initializing...' : 'Initialize SecureVault'}
            </button>
          </div>
        </div>
      )}

      {step === 3 && (
        <div className="space-y-4">
          <CheckCircle size={36} className="text-success" />
          <h2 className="heading">Setup Complete</h2>
          <p className="hint">
            SecureVault has been initialized successfully.
            You can now sign in with your administrator account.
          </p>
          <button
            onClick={() => navigate('/login')}
            className="btn btn-primary h-10 w-full"
          >
            Sign In
          </button>
        </div>
      )}
    </AuthLayout>
  )
}
