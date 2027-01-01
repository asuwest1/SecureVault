import { useState } from 'react'
import { NavLink, Outlet, useLocation } from 'react-router-dom'
import { FileText, Folder, KeyRound, LogOut, Menu, ShieldCheck, Trash2, Upload, UserCog, Users, Vault, X, type LucideIcon } from 'lucide-react'
import { DialMark } from '@/components/Dial'
import { useAuth } from '@/hooks/useAuth'

const itemClass = 'flex w-full items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors hover:bg-accent hover:text-foreground'

/** The sidebar around every signed-in page. */
export function AppShell() {
  const { username, isSuperAdmin, logout } = useAuth()
  const [open, setOpen] = useState(false)
  const inSecret = useLocation().pathname.startsWith('/secrets/')
  const item = (to: string, label: string, Icon: LucideIcon) =>
    <NavLink to={to} end={to === '/'} onClick={() => setOpen(false)}
      className={({ isActive }) => `${itemClass} ${isActive || (to === '/' && inSecret) ? 'bg-accent font-medium text-foreground' : 'text-muted-foreground'}`}>
      {({ isActive }) => <><Icon size={17} aria-hidden="true" className={isActive || (to === '/' && inSecret) ? 'text-primary' : ''} /> {label}</>}
    </NavLink>

  return <div className="min-h-screen lg:flex">
    <aside className="flex flex-col border-b border-border bg-card lg:sticky lg:top-0 lg:h-screen lg:w-60 lg:shrink-0 lg:border-b-0 lg:border-r">
      <div className="flex items-center gap-2.5 px-5 py-4 lg:py-5">
        <DialMark />
        <div className="min-w-0 flex-1">
          <p className="font-semibold leading-tight">SecureVault</p>
          <p className="truncate text-xs text-muted-foreground">Welcome, {username}</p>
        </div>
        <button className="btn btn-icon lg:hidden" aria-label="Menu" aria-expanded={open} onClick={() => setOpen(o => !o)}>
          {open ? <X size={18} /> : <Menu size={18} />}
        </button>
      </div>

      <div className={`${open ? 'flex' : 'hidden'} min-h-0 flex-1 flex-col gap-6 overflow-y-auto px-2 pb-3 lg:flex`}>
        <nav aria-label="Main" className="space-y-0.5">
          {item('/', 'Vault', Vault)}
          {item('/trash', 'Trash', Trash2)}
        </nav>
        {isSuperAdmin && <nav aria-label="Administration" className="space-y-0.5">
          <p className="px-3 pb-1 text-xs text-muted-foreground">Administration</p>
          {item('/admin/users', 'Users', Users)}
          {item('/admin/roles', 'Roles', UserCog)}
          {item('/admin/folders', 'Folders', Folder)}
          {item('/admin/import', 'Import', Upload)}
          {item('/audit', 'Audit Log', FileText)}
          {item('/admin/sign-in', 'Sign-in settings', KeyRound)}
        </nav>}
        <div className="mt-auto space-y-0.5">
          {item('/account/security', 'Account security', ShieldCheck)}
          <button onClick={() => logout()} className={`${itemClass} text-muted-foreground`}><LogOut size={17} aria-hidden="true" /> Sign Out</button>
        </div>
      </div>
    </aside>
    <div className="min-w-0 flex-1"><Outlet /></div>
  </div>
}
