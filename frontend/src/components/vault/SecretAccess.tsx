import { useQuery } from '@tanstack/react-query'
import { rolesApi, secretsApi } from '@/api'
import { ErrorBanner } from '@/components/ErrorBanner'
import { PermissionEditor } from '@/components/PermissionEditor'
import { useSave } from '@/hooks/useSave'

/** For Super Admins: which roles a single secret is restricted to. */
export function SecretAccess({ secretId }: { secretId: string }) {
  const acl = useQuery({ queryKey: ['secret-acl', secretId], queryFn: () => secretsApi.getAcl(secretId) })
  const roles = useQuery({ queryKey: ['roles'], queryFn: () => rolesApi.list() })
  const { save, busy, error } = useSave('secret-acl')
  const entries = acl.data ?? []

  return <section className="mt-6 space-y-2">
    <h2 className="text-lg font-semibold">Access</h2>
    <ErrorBanner message={error} />
    {(acl.isError || roles.isError) && <p role="alert">Unable to load access.</p>}
    {acl.data && <p className="text-sm text-muted-foreground">{entries.length === 0
      ? 'Follows the folder’s permissions. Adding a role restricts this secret to the roles listed here.'
      : 'Restricted to these roles. Folder permissions don’t apply. Super Admins always have access.'}</p>}
    {acl.data && roles.data && <PermissionEditor entries={entries} roles={roles.data} names={['View', 'Change', 'Delete']} busy={busy}
      onSet={(roleId, permissions) => {
        if (entries.length === 0 && !confirm('Restrict this secret? Every role not listed here loses the access it has through the folder.')) return
        save(() => rolesApi.setSecretAcl(roleId, secretId, permissions))
      }}
      onRemove={entry => {
        if (entries.length === 1 && !confirm('Lift the restriction? Everyone with access to the folder will have access to this secret again.')) return
        save(() => rolesApi.removeSecretAcl(entry.roleId, secretId))
      }} />}
  </section>
}
