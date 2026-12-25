import { sessionSignal } from '@/session'
import { useAuthStore, decodeJwtPayload } from '@/stores/authStore'

const API_BASE = '/api/v1'

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly data?: unknown,
  ) {
    super(message)
    this.name = 'ApiError'
  }
}

/** The server's explanation of a rejected request (4xx), or the fallback. */
export function errorMessage(err: unknown, fallback: string): string {
  const message = err instanceof ApiError && err.status < 500
    ? (err.data as { error?: unknown } | null | undefined)?.error
    : undefined
  return typeof message === 'string' ? message : fallback
}

let isRefreshing = false
let refreshPromise: Promise<boolean> | null = null

/**
 * Silent token refresh via HttpOnly cookie.
 * Returns true if successful.
 * Exported so useAuth hook can delegate to this single implementation.
 */
export async function silentRefresh(): Promise<boolean> {
  if (isRefreshing && refreshPromise) return refreshPromise

  isRefreshing = true
  const signal = sessionSignal()
  refreshPromise = (async () => {
    try {
      const res = await fetch(`${API_BASE}/auth/refresh`, {
        method: 'POST',
        signal,
        credentials: 'include',  // Required for HttpOnly cookie
      })

      if (signal.aborted) return false
      if (!res.ok) {
        useAuthStore.getState().clearAuth()
        return false
      }

      const data = await res.json()
      if (signal.aborted) return false
      const payload = decodeJwtPayload(data.accessToken)
      if (payload) {
        useAuthStore.getState().setAuth(data.accessToken, payload)
      }
      return !!payload
    } catch {
      if (signal.aborted) return false
      useAuthStore.getState().clearAuth()
      return false
    } finally {
      isRefreshing = false
      refreshPromise = null
    }
  })()

  return refreshPromise
}

/**
 * Typed fetch wrapper with automatic silent refresh on 401.
 * Always sends credentials: 'include' for HttpOnly cookie.
 */
export async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const { accessToken, userId } = useAuthStore.getState()
  const signal = sessionSignal()

  const headers: HeadersInit = {
    'Content-Type': 'application/json',
    ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
    ...options.headers,
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    signal,
    credentials: 'include',  // Always include for HttpOnly refresh cookie
    headers,
  })

  if (signal.aborted) throw new DOMException('Session changed', 'AbortError')

  // Silent refresh on 401 — retry once
  if (response.status === 401 && !['/auth/login', '/auth/mfa/verify'].includes(path)) {
    const refreshed = await silentRefresh()
    if (!refreshed) throw new ApiError(401, 'Session expired. Please log in again.')

    const { accessToken: newToken, userId: refreshedUserId } = useAuthStore.getState()
    if (userId && userId !== refreshedUserId) throw new DOMException('Account changed', 'AbortError')
    const retryResponse = await fetch(`${API_BASE}${path}`, {
      ...options,
      signal: sessionSignal(),
      credentials: 'include',
      headers: {
        ...headers,
        Authorization: `Bearer ${newToken}`,
      },
    })

    if (!retryResponse.ok) {
      const errorData = await retryResponse.json().catch(() => null)
      throw new ApiError(retryResponse.status, `Request failed: ${retryResponse.status}`, errorData)
    }

    return readResponse<T>(retryResponse)
  }

  if (!response.ok) {
    const errorData = await response.json().catch(() => null)
    throw new ApiError(response.status, `Request failed: ${response.status}`, errorData)
  }

  // Handle 204 No Content
  if (response.status === 204) return undefined as T

  return readResponse<T>(response)
}

async function readResponse<T>(response: Response): Promise<T> {
  if (response.status === 204) return undefined as T
  const body = await response.text()
  return body ? JSON.parse(body) as T : undefined as T
}

// ─────────────────────────────────────────────────────────────────────────────
// Auth API
// ─────────────────────────────────────────────────────────────────────────────

export const authApi = {
  login: (username: string, password: string) =>
    apiRequest<{
      accessToken: string
      expiresAt: string
      mfaRequired: boolean
      mfaToken?: string
    }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),

  verifyMfa: (mfaToken: string, code: string) =>
    apiRequest<{ accessToken: string; expiresAt: string }>('/auth/mfa/verify', {
      method: 'POST',
      body: JSON.stringify({ mfaToken, code }),
    }),

  enableMfa: (code: string) =>
    apiRequest<{ accessToken: string; recoveryCodes: string[] }>('/auth/mfa/enable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  countRecoveryCodes: () =>
    apiRequest<{ remaining: number }>('/auth/mfa/recovery-codes'),

  regenerateRecoveryCodes: (code: string) =>
    apiRequest<{ recoveryCodes: string[] }>('/auth/mfa/recovery-codes', {
      method: 'POST',
      body: JSON.stringify({ code }),
    }),

  changePassword: (currentPassword: string, newPassword: string) =>
    apiRequest<{ accessToken: string }>('/auth/change-password', {
      method: 'POST',
      body: JSON.stringify({ currentPassword, newPassword }),
    }),

  logout: () =>
    apiRequest<void>('/auth/logout', { method: 'POST' }),

  refresh: () =>
    fetch(`${API_BASE}/auth/refresh`, { method: 'POST', credentials: 'include' }),
}

// ─────────────────────────────────────────────────────────────────────────────
// Secrets API
// ─────────────────────────────────────────────────────────────────────────────

export interface SecretSummary {
  id: string
  name: string
  type: string
  folderId: string
  username?: string
  url?: string
  tags: string[]
  createdAt: string
  updatedAt: string
}

export interface SecretDetail extends SecretSummary {
  notes?: string
  createdByUserId: string
  permissions?: string
}

export interface DeletedSecret {
  id: string
  name: string
  deletedAt: string
  purgeAfter?: string
}

/** Permissions of one role, in the server's text form; see parsePermissions. */
export interface AclEntry {
  roleId: string
  roleName: string
  permissions: string
}

export const secretsApi = {
  list: (params?: Record<string, string | number | undefined>) => {
    const qs = params
      ? '?' + new URLSearchParams(
          Object.entries(params)
            .filter(([, v]) => v !== undefined)
            .map(([k, v]) => [k, String(v)])
        ).toString()
      : ''
    return apiRequest<{ items: SecretSummary[]; totalCount: number }>(`/secrets${qs}`)
  },

  get: (id: string) =>
    apiRequest<SecretDetail>(`/secrets/${id}`),

  getValue: (id: string) =>
    apiRequest<{ value: string }>(`/secrets/${id}/value`),

  create: (data: Record<string, unknown>) =>
    apiRequest<SecretDetail>('/secrets', {
      method: 'POST',
      body: JSON.stringify(data),
    }),

  update: (id: string, data: Record<string, unknown>) =>
    apiRequest<SecretDetail>(`/secrets/${id}`, {
      method: 'PUT',
      body: JSON.stringify(data),
    }),

  delete: (id: string) =>
    apiRequest<void>(`/secrets/${id}`, { method: 'DELETE' }),

  getVersions: (id: string) =>
    apiRequest<Array<{ id: string; versionNumber: number; createdAt: string }>>(`/secrets/${id}/versions`),
  getVersionValue: (id: string, version: number) =>
    apiRequest<{ value: string }>(`/secrets/${id}/versions/${version}`),
  restoreVersion: (id: string, version: number) =>
    apiRequest<void>(`/secrets/${id}/versions/${version}/restore`, { method: 'POST' }),

  listDeleted: (page: number, pageSize: number) =>
    apiRequest<{ items: DeletedSecret[]; totalCount: number }>(`/secrets/deleted?page=${page}&pageSize=${pageSize}`),
  restore: (id: string) =>
    apiRequest<void>(`/secrets/${id}/restore`, { method: 'POST' }),

  getAcl: (id: string) =>
    apiRequest<AclEntry[]>(`/secrets/${id}/acl`),
}

// ─────────────────────────────────────────────────────────────────────────────
// Folders API
// ─────────────────────────────────────────────────────────────────────────────

export interface FolderNode {
  id: string
  name: string
  parentFolderId?: string
  depth: number
  createdAt: string
  children: FolderNode[]
}

export const foldersApi = {
  list: () => apiRequest<FolderNode[]>('/folders'),
  get: (id: string) => apiRequest<FolderNode>(`/folders/${id}`),
  create: (data: { name: string; parentFolderId?: string }) =>
    apiRequest<FolderNode>('/folders', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: string, data: { name: string }) =>
    apiRequest<FolderNode>(`/folders/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (id: string) =>
    apiRequest<void>(`/folders/${id}`, { method: 'DELETE' }),
  getAcl: (id: string) => apiRequest<AclEntry[]>(`/folders/${id}/acl`),
  setAcl: (id: string, roleId: string, permissions: number) =>
    apiRequest<void>(`/folders/${id}/acl`, { method: 'PUT', body: JSON.stringify({ roleId, permissions }) }),
}

// ─────────────────────────────────────────────────────────────────────────────
// Roles API
// ─────────────────────────────────────────────────────────────────────────────

export interface Role {
  id: string
  name: string
  description?: string
  memberCount: number
}

export interface RoleImpact {
  users: { id: string; username: string }[]
  secrets: { id: string; name: string; isDeleted: boolean; onlyRole: boolean }[]
  folderCount: number
  directoryGroups: string[]
  canDelete: boolean
}

export const rolesApi = {
  list: () => apiRequest<Role[]>('/roles'),
  create: (data: { name: string; description?: string }) =>
    apiRequest<Role>('/roles', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: string, data: { name: string; description?: string }) =>
    apiRequest<Role>(`/roles/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (id: string) => apiRequest<void>(`/roles/${id}`, { method: 'DELETE' }),
  getImpact: (id: string) => apiRequest<RoleImpact>(`/roles/${id}/impact`),
  setSecretAcl: (id: string, secretId: string, permissions: number) =>
    apiRequest<void>(`/roles/${id}/secret-acl`, { method: 'PUT', body: JSON.stringify({ secretId, permissions }) }),
  removeSecretAcl: (id: string, secretId: string) =>
    apiRequest<void>(`/roles/${id}/secret-acl/${secretId}`, { method: 'DELETE' }),
}

// ─────────────────────────────────────────────────────────────────────────────
// Users API
// ─────────────────────────────────────────────────────────────────────────────

export type ApiTokenScope = 'Read' | 'ReadWrite' | 'Admin'

export interface UserSummary {
  id: string
  username: string
  isActive: boolean
  roleIds: string[]
}

export const usersApi = {
  list: () => apiRequest<unknown[]>('/users'),
  get: (id: string) => apiRequest<unknown>(`/users/${id}`),
  create: (data: Record<string, unknown>) =>
    apiRequest<unknown>('/users', { method: 'POST', body: JSON.stringify(data) }),
  update: (id: string, data: Record<string, unknown>) =>
    apiRequest<unknown>(`/users/${id}`, { method: 'PUT', body: JSON.stringify(data) }),
  delete: (id: string) =>
    apiRequest<void>(`/users/${id}`, { method: 'DELETE' }),
  unlock: (id: string) =>
    apiRequest<void>(`/users/${id}/unlock`, { method: 'POST' }),
  resetPassword: (id: string) =>
    apiRequest<{ temporaryPassword: string }>(`/users/${id}/reset-password`, { method: 'POST' }),
  resetMfa: (id: string) =>
    apiRequest<void>(`/users/${id}/reset-mfa`, { method: 'POST' }),
  assignRole: (id: string, roleId: string) =>
    apiRequest<void>(`/users/${id}/roles`, { method: 'POST', body: JSON.stringify({ roleId }) }),
  removeRole: (id: string, roleId: string) =>
    apiRequest<void>(`/users/${id}/roles/${roleId}`, { method: 'DELETE' }),
  createApiToken: (id: string, data: { name: string; scope: ApiTokenScope; expiresAt?: string }) =>
    apiRequest<{ name: string; token: string }>(`/users/${id}/api-tokens`, { method: 'POST', body: JSON.stringify(data) }),
}

// ─────────────────────────────────────────────────────────────────────────────
// Audit API
// ─────────────────────────────────────────────────────────────────────────────

export interface ImportResult {
  secrets: number
  existing: number
  newFolders: string[]
  skipped: string[]
  warnings: string[]
}

export const importApi = {
  run: (data: { content: string; folderId: string; dryRun: boolean }) =>
    apiRequest<ImportResult>('/import', { method: 'POST', body: JSON.stringify(data) }),
}

export interface AuditEntry {
  id: number
  eventTime: string
  action: string
  actorUsername?: string
  targetType?: string
  targetId?: string
  ipAddress?: string
}

export interface AuditCheck {
  valid: boolean
  checked: number
  unprotected: number
  since?: string
  problemEntryId?: number
  problem?: string
}

export const auditApi = {
  verify: () => apiRequest<AuditCheck>('/audit/verify'),

  list: (params?: Record<string, string | number | undefined>) => {
    const qs = params
      ? '?' + new URLSearchParams(
          Object.entries(params)
            .filter(([, v]) => v !== undefined)
            .map(([k, v]) => [k, String(v)])
        ).toString()
      : ''
    return apiRequest<{ items: AuditEntry[]; totalCount: number }>(`/audit${qs}`)
  },

  /**
   * Streams the audit log as CSV and triggers a browser download.
   * Uses the in-memory bearer token via apiRequest's auth flow — a plain
   * <a href> cannot attach the token, so the server would reject it with 401.
   */
  downloadCsv: async (filename = 'audit-log.csv'): Promise<void> => {
    const { accessToken, userId } = useAuthStore.getState()
    const signal = sessionSignal()
    const res = await fetch(`${API_BASE}/audit/export`, {
      signal,
      credentials: 'include',
      headers: accessToken ? { Authorization: `Bearer ${accessToken}` } : {},
    })

    if (signal.aborted) throw new DOMException('Session changed', 'AbortError')
    if (res.status === 401) {
      const refreshed = await silentRefresh()
      if (!refreshed) throw new ApiError(401, 'Session expired. Please log in again.')
      const { accessToken: newToken, userId: refreshedUserId } = useAuthStore.getState()
      if (userId !== refreshedUserId) throw new DOMException('Account changed', 'AbortError')
      const retry = await fetch(`${API_BASE}/audit/export`, {
        signal: sessionSignal(),
        credentials: 'include',
        headers: newToken ? { Authorization: `Bearer ${newToken}` } : {},
      })
      if (!retry.ok) throw new ApiError(retry.status, `Export failed: ${retry.status}`)
      return triggerDownload(await retry.blob(), filename)
    }

    if (!res.ok) throw new ApiError(res.status, `Export failed: ${res.status}`)
    return triggerDownload(await res.blob(), filename)
  },
}

function triggerDownload(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}
