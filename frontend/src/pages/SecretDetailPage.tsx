import { useState } from 'react'
import { useParams, Link, useNavigate } from 'react-router-dom'
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query'
import { Trash2, Edit2 } from 'lucide-react'
import { secretsApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { Page } from '@/components/Page'
import { RevealButton } from '@/components/vault/RevealButton'
import { SecretAccess } from '@/components/vault/SecretAccess'
import { VersionHistory } from '@/components/vault/VersionHistory'
import { useAuthStore } from '@/stores/authStore'
import { Permission, parsePermissions } from '@/utils/permissions'

export function SecretDetailPage() {
  const { id } = useParams<{ id: string }>()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [error, setError] = useState<string | null>(null)
  const isSuperAdmin = useAuthStore(s => s.isSuperAdmin)

  const { data: secret, isLoading } = useQuery({
    queryKey: ['secret', id],
    queryFn: () => secretsApi.get(id!),
    enabled: !!id,
  })

  const deleteMutation = useMutation({
    mutationFn: () => secretsApi.delete(id!),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['secrets'] })
      queryClient.invalidateQueries({ queryKey: ['deleted-secrets'] })
      navigate('/')
    },
    onError: () => setError('Failed to delete secret.'),
  })

  if (isLoading) return <p className="hint p-8">Loading...</p>

  if (!secret) {
    return (
      <Page title="Secret not found." description="It may have been deleted, or you don't have access to it.">
        <Link to="/" className="btn">Back to vault</Link>
      </Page>
    )
  }

  const permissions = parsePermissions(secret.permissions)
  const canChange = (permissions & Permission.Change) !== 0
  const canDelete = (permissions & Permission.Delete) !== 0

  return (
    <Page title={secret.name} actions={<>
      {canChange && <Link to={`/secrets/${id}/edit`} className="btn"><Edit2 size={15} /> Edit</Link>}
      {canDelete && <button className="btn btn-danger" onClick={() => {
        if (confirm('Delete this secret? It will be recoverable for 30 days.')) deleteMutation.mutate()
      }}><Trash2 size={15} /> Delete</button>}
    </>}>
      <ErrorBanner message={error ?? ''} />

      <dl className="rows">
        <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-muted-foreground">Type</dt>
          <dd>{secret.type}</dd>
        </div>

        {secret.username && (
          <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">Username</dt>
            <dd className="break-all font-mono">{secret.username}</dd>
          </div>
        )}

        {secret.url && (
          <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">URL</dt>
            <dd>
              <a href={secret.url} target="_blank" rel="noopener noreferrer"
                 className="link block truncate">
                {secret.url}
              </a>
            </dd>
          </div>
        )}

        <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-muted-foreground">Value</dt>
          <dd>
            <RevealButton
              key={secret.updatedAt}
              secretId={id!}
              onError={(msg) => setError(msg)}
            />
          </dd>
        </div>

        {secret.notes && (
          <div className="grid gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">Notes</dt>
            <dd className="whitespace-pre-wrap">{secret.notes}</dd>
          </div>
        )}

        {secret.tags.length > 0 && (
          <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">Tags</dt>
            <dd className="flex flex-wrap gap-1.5">
              {secret.tags.map((tag) => (
                <span key={tag} className="chip">
                  #{tag}
                </span>
              ))}
            </dd>
          </div>
        )}

        <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-muted-foreground">Created</dt>
          <dd className="text-muted-foreground">
            {new Date(secret.createdAt).toLocaleString()}
          </dd>
        </div>

        <div className="grid items-center gap-x-6 gap-y-1 px-5 py-3.5 sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-muted-foreground">Updated</dt>
          <dd className="text-muted-foreground">
            {new Date(secret.updatedAt).toLocaleString()}
          </dd>
        </div>
      </dl>

      {canChange && <VersionHistory secretId={id!} />}
      {isSuperAdmin && <SecretAccess secretId={id!} />}
    </Page>
  )
}
