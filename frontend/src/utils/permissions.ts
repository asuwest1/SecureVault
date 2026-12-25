/** Bit values of the server's SecretPermission enum. */
export const Permission = { View: 1, Add: 2, Change: 4, Delete: 8 } as const
export type PermissionName = keyof typeof Permission

/** Parses the server's text form: "View, Change", "Full" or "None". */
export function parsePermissions(text: string | undefined): number {
  if (!text || text === 'None') return 0
  if (text === 'Full') return 15
  return text.split(', ').reduce((mask, name) => mask | (Permission[name as PermissionName] ?? 0), 0)
}
