import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { ArrowLeft } from 'lucide-react'

interface Props {
  title: string
  description?: ReactNode
  /** Where this page was opened from, if not the sidebar. */
  back?: { to: string; label: string }
  actions?: ReactNode
  wide?: boolean
  children: ReactNode
}

/** The frame of every signed-in page except the vault itself. */
export function Page({ title, description, back, actions, wide, children }: Props) {
  return <main className={`w-full px-5 py-6 sm:px-8 sm:py-8 ${wide ? 'max-w-7xl' : 'max-w-4xl'}`}>
    {back && <Link to={back.to} className="mb-3 inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"><ArrowLeft size={15} /> {back.label}</Link>}
    <div className="mb-6 flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
      <div className="min-w-0">
        <h1 className="break-words text-2xl font-bold tracking-tight">{title}</h1>
        {description && <p className="mt-1.5 max-w-2xl text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
    <div className="space-y-5">{children}</div>
  </main>
}
