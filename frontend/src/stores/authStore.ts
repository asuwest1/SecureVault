import { create } from 'zustand'
import { resetSession } from '@/session'

// Access token stored in module-scope memory ONLY.
// Never localStorage, never sessionStorage.
// Page refresh clears the token — silent refresh via HttpOnly cookie.

interface AuthState {
  accessToken: string | null
  userId: string | null
  username: string | null
  isSuperAdmin: boolean
  mustChangePassword: boolean
  mustEnrollMfa: boolean
  roleIds: string[]
  expiresAt: Date | null

  setAuth: (token: string, payload: JwtPayload) => void
  clearAuth: () => void
  isAuthenticated: () => boolean
}

interface JwtPayload {
  sub: string
  name: string
  is_super_admin: string
  must_change_password?: string
  must_enroll_mfa?: string
  role_ids: string | string[]
  exp: number
  security_version?: string
}

export const useAuthStore = create<AuthState>((set, get) => ({
  accessToken: null,
  userId: null,
  username: null,
  isSuperAdmin: false,
  mustChangePassword: false,
  mustEnrollMfa: false,
  roleIds: [],
  expiresAt: null,

  setAuth: (token: string, payload: JwtPayload) => {
    const previous = decodeJwtPayload(get().accessToken ?? '')
    if (get().userId !== payload.sub || previous?.security_version !== payload.security_version ||
        previous?.is_super_admin !== payload.is_super_admin ||
        JSON.stringify(previous?.role_ids) !== JSON.stringify(payload.role_ids)) resetSession()
    set({
      accessToken: token,
      userId: payload.sub,
      username: payload.name,
      isSuperAdmin: payload.is_super_admin === 'true',
      mustChangePassword: payload.must_change_password === 'true',
      mustEnrollMfa: payload.must_enroll_mfa === 'true',
      roleIds: Array.isArray(payload.role_ids)
        ? payload.role_ids
        : payload.role_ids
          ? [payload.role_ids]
          : [],
      expiresAt: new Date(payload.exp * 1000),
    })
  },

  clearAuth: () => {
    resetSession()
    set({
      accessToken: null,
      userId: null,
      username: null,
      isSuperAdmin: false,
      mustChangePassword: false,
      mustEnrollMfa: false,
      roleIds: [],
      expiresAt: null,
    })
  },

  isAuthenticated: () => {
    const { accessToken, expiresAt } = get()
    return !!accessToken && !!expiresAt && expiresAt > new Date()
  },
}))

/** Decodes a JWT payload without verification (verification is done server-side). */
export function decodeJwtPayload(token: string): JwtPayload | null {
  try {
    const [, payloadB64] = token.split('.')
    const json = atob(payloadB64.replace(/-/g, '+').replace(/_/g, '/'))
    return JSON.parse(json) as JwtPayload
  } catch {
    return null
  }
}
