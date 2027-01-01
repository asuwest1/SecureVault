import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useQuery } from '@tanstack/react-query'
import { BadgeCheck, Braces, KeyRound, Plus, Search, StickyNote, Terminal, type LucideIcon } from 'lucide-react'
import { secretsApi, foldersApi, type FolderNode } from '@/api'
import { Pager } from '@/components/Pager'
import { useDebounced } from '@/hooks/useDebounced'

const pageSize = 50
const typeIcons: Record<string, LucideIcon> = { Password: KeyRound, ApiKey: Braces, Certificate: BadgeCheck, SshKey: Terminal, Note: StickyNote }

function withDepth(nodes: FolderNode[], depth = 0): { folder: FolderNode; depth: number }[] {
  return nodes.flatMap(folder => [{ folder, depth }, ...withDepth(folder.children, depth + 1)])
}

export function VaultPage() {
  const [search, setSearch] = useState('')
  const settledSearch = useDebounced(search)
  const [selectedFolder, setSelectedFolder] = useState<string | undefined>()
  const [page, setPage] = useState(1)
  const selectFolder = (id?: string) => { setSelectedFolder(id); setPage(1) }

  const { data: folders } = useQuery({
    queryKey: ['folders'],
    queryFn: () => foldersApi.list(),
  })

  const { data: secrets, isLoading } = useQuery({
    queryKey: ['secrets', settledSearch, selectedFolder, page],
    queryFn: () => secretsApi.list({
      query: settledSearch || undefined,
      folderId: selectedFolder,
      page,
      pageSize,
    }),
    staleTime: 10_000,
  })

  const folderButton = (label: string, id?: string, depth = 0) =>
    <button key={id ?? 'all'} onClick={() => selectFolder(id)} aria-current={selectedFolder === id}
      style={{ paddingLeft: `${0.75 + depth}rem` }}
      className={`block w-full truncate rounded-md py-1.5 pr-3 text-left text-sm transition-colors hover:bg-accent hover:text-foreground ${
        selectedFolder === id ? 'bg-accent font-medium text-foreground' : 'text-muted-foreground'}`}>
      {label}
    </button>

  return <main className="w-full max-w-7xl px-5 py-6 sm:px-8 sm:py-8">
    <div className="mb-6 flex flex-wrap items-center gap-3">
      <h1 className="mr-auto text-2xl font-bold tracking-tight">Vault</h1>
      <div className="relative order-last w-full sm:order-none sm:w-80">
        <Search size={16} aria-hidden="true" className="absolute left-3 top-1/2 -translate-y-1/2 text-muted-foreground" />
        <input type="search" aria-label="Search secrets" placeholder="Search secrets..." value={search}
          onChange={(e) => { setSearch(e.target.value); setPage(1) }} className="field field-inline pl-9" />
      </div>
      <Link to="/secrets/new" className="btn btn-primary"><Plus size={16} /> New Secret</Link>
    </div>

    <div className="grid items-start gap-6 md:grid-cols-[13rem_minmax(0,1fr)] lg:gap-8">
      <nav aria-label="Folders" className="max-h-48 space-y-0.5 overflow-y-auto md:max-h-none">
        {folderButton('All Secrets')}
        {withDepth(folders ?? []).map(({ folder, depth }) => folderButton(folder.name, folder.id, depth))}
      </nav>

      <div className="min-w-0 space-y-4">
        {isLoading && <p className="hint">Loading...</p>}
        {secrets?.items.length === 0 && <p className="panel p-10 text-center text-muted-foreground">No secrets found.</p>}
        {!!secrets?.items.length && <div className="rows">
          {secrets.items.map(secret => {
            const Icon = typeIcons[secret.type] ?? KeyRound
            return <Link key={secret.id} to={`/secrets/${secret.id}`}
              className="flex items-center gap-4 px-4 py-3 transition-colors hover:bg-accent focus-visible:-outline-offset-2">
              <span className="grid h-9 w-9 shrink-0 place-items-center rounded-md bg-muted text-primary"><Icon size={17} aria-hidden="true" /></span>
              <div className="min-w-0 flex-1">
                <h3 className="truncate font-semibold">{secret.name}</h3>
                <span className="flex gap-x-4 text-muted-foreground">
                  {secret.username && <span className="truncate">{secret.username}</span>}
                  {secret.url && <span className="hidden truncate sm:inline">{secret.url}</span>}
                </span>
              </div>
              <span className="hidden flex-wrap justify-end gap-1.5 lg:flex">
                {secret.tags.map(tag => <span key={tag} className="chip">#{tag}</span>)}
              </span>
              <span className="w-20 shrink-0 text-right text-xs text-muted-foreground">{secret.type}</span>
            </Link>
          })}
        </div>}
        <Pager page={page} pageSize={pageSize} total={secrets?.totalCount ?? 0} onPage={setPage} />
      </div>
    </div>
  </main>
}
