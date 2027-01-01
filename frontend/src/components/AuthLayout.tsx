import type { ReactNode } from 'react'
import { DialFace, DialMark } from '@/components/Dial'

/** Pages seen before the vault opens. The dial turns to a new number at each step. */
export function AuthLayout({ dial, title, description, children }: { dial: number; title: string; description?: ReactNode; children: ReactNode }) {
  return <div className="flex min-h-screen">
    <div className="relative hidden w-[46%] overflow-hidden border-r border-border lg:block">
      <DialFace position={dial} className="absolute right-[14%] top-1/2 h-[min(92vh,52rem)] w-auto max-w-none -translate-y-1/2" />
    </div>
    <main className="flex flex-1 items-center px-6 py-10 sm:px-12 lg:px-20">
      <div className="mx-auto w-full max-w-sm lg:mx-0">
        <p className="mb-10 flex items-center gap-2.5 font-semibold"><DialMark /> SecureVault</p>
        <h1 className="text-3xl font-bold tracking-tight">{title}</h1>
        {description && <p className="mt-2 text-muted-foreground">{description}</p>}
        <div className="mt-8">{children}</div>
      </div>
    </main>
  </div>
}
