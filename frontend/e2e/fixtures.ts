import { createHmac, randomBytes, randomInt } from 'node:crypto'
import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { test as base, expect, type APIRequestContext, type Page } from '@playwright/test'

export { expect }

const here = path.dirname(fileURLToPath(import.meta.url))
export const tokenFile = path.join(here, '.tmp', 'keys', 'admin-token.txt')

export interface Account { id: string; username: string; password: string }
export const Permission = { View: 1, Add: 2, Change: 4, Delete: 8 } as const

export const unique = (prefix: string) => `${prefix}-${randomBytes(4).toString('hex')}`
export const strongPassword = () => `Vault!${randomBytes(9).toString('hex')}Z9`

/** Creates what a test needs through the API, using the Admin token made during first-run setup. */
export class Vault {
  constructor(private readonly request: APIRequestContext) {}

  async call<T = void>(method: string, url: string, data?: unknown): Promise<T> {
    const response = await this.request.fetch(`/api/v1${url}`,
      { method, data, headers: { 'X-Api-Token': readFileSync(tokenFile, 'utf8') } })
    const body = await response.text()
    expect(response.ok(), `${method} ${url}: ${response.status()} ${body}`).toBe(true)
    return (body ? JSON.parse(body) : undefined) as T
  }

  async user(options: { isSuperAdmin?: boolean; roleId?: string } = {}): Promise<Account> {
    const username = unique(options.isSuperAdmin ? 'admin' : 'user')
    const password = strongPassword()
    const { id } = await this.call<{ id: string }>('POST', '/users',
      { username, email: `${username}@example.com`, password, isSuperAdmin: !!options.isSuperAdmin })
    if (options.roleId) await this.call('POST', `/users/${id}/roles`, { roleId: options.roleId })
    return { id, username, password }
  }

  async folder(parentFolderId?: string) {
    const name = unique('folder')
    return { name, id: (await this.call<{ id: string }>('POST', '/folders', { name, parentFolderId })).id }
  }

  async role(folderId?: string, permissions = 0) {
    const name = unique('role')
    const { id } = await this.call<{ id: string }>('POST', '/roles', { name })
    if (folderId) await this.call('PUT', `/folders/${folderId}/acl`, { roleId: id, permissions })
    return { name, id }
  }

  async secret(folderId: string, fields: Record<string, unknown> = {}) {
    const secret = { name: unique('secret'), value: strongPassword(), type: 'Password', ...fields }
    return { ...secret, id: (await this.call<{ id: string }>('POST', '/secrets', { ...secret, folderId })).id }
  }
}

// What IIS adds in production, so that the tests notice anything the policy would block
const csp = /name="Content-Security-Policy"\s+value="([^"]+)"/
  .exec(readFileSync(path.join(here, '..', '..', 'scripts', 'iis-web.config'), 'utf8'))![1]

export const test = base.extend<{ address: string; vault: Vault; admin: Account }>({
  // Each test comes from its own address, so the real rate limits stay on without tests using up
  // each other's. The API trusts this header from localhost, where the reverse proxy runs.
  // eslint-disable-next-line no-empty-pattern
  address: async ({}, provide) => provide(`10.${randomInt(256)}.${randomInt(256)}.${randomInt(1, 255)}`),
  extraHTTPHeaders: async ({ address }, provide) => provide({ 'X-Forwarded-For': address }),

  context: async ({ context, baseURL }, provide) => {
    const problems: string[] = []
    context.on('weberror', e => problems.push(String(e.error())))
    context.on('console', m => { if (/Content Security Policy/i.test(m.text())) problems.push(m.text()) })
    await context.route(
      url => url.origin === baseURL && !/^\/(api|assets)\//.test(url.pathname),
      async route => {
        const response = await route.fetch()
        await route.fulfill({ response, headers: { ...response.headers(), 'content-security-policy': csp } })
      })
    await provide(context)
    expect(problems, 'page errors and Content Security Policy violations').toEqual([])
  },

  vault: async ({ request }, provide) => provide(new Vault(request)),

  /** A Super Admin of the test's own: signing out ends all of an account's sessions. */
  admin: async ({ vault }, provide) => provide(await vault.user({ isSuperAdmin: true })),
})

/** An input by its form name; several pages have labels that contain one another ("Name", "Username"). */
export const field = (page: Page, name: string) => page.locator(`[name="${name}"]`)

export async function submitLogin(page: Page, { username, password }: Pick<Account, 'username' | 'password'>) {
  await page.getByLabel('Username').fill(username)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Sign In' }).click()
}

export async function signIn(page: Page, account: Account) {
  await page.goto('/login')
  await submitLogin(page, account)
  await expect(page.getByText(`Welcome, ${account.username}`)).toBeVisible()
}

/** The server takes each code once, and codes up to one step early: use ahead = 1 for a second code. */
export function totp(base32: string, ahead = 0): string {
  const bits = [...base32.replace(/=+$/, '')]
    .map(c => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('')
  const key = Buffer.from(bits.match(/.{8}/g)!.map(b => parseInt(b, 2)))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + ahead))
  const hash = createHmac('sha1', key).update(counter).digest()
  const number = hash.readUInt32BE(hash[hash.length - 1] & 15) & 0x7fffffff
  return String(number % 1_000_000).padStart(6, '0')
}

/** Goes through the authenticator setup on the current page. */
export async function setUpMfa(page: Page) {
  await page.getByRole('button', { name: 'Set up MFA' }).click()
  await expect(page.getByRole('img', { name: 'MFA setup QR code' })).toBeVisible()
  const secret = await page.locator('p:has-text("setup key") + code').innerText()
  await page.getByLabel('6-digit code').fill(totp(secret))
  await page.getByRole('button', { name: 'Enable MFA' }).click()
  const list = page.getByRole('region', { name: 'Recovery codes' })
  await expect(list.getByRole('listitem')).toHaveCount(10)
  const recoveryCodes = await list.getByRole('listitem').allInnerTexts()
  await list.getByRole('button', { name: "I've saved them" }).click()
  return { secret, recoveryCodes }
}

/** Follows a link in the vault's sidebar. Exact, because secrets are links too. */
export const openPage = (page: Page, name: string) => page.getByRole('link', { name, exact: true }).click()

/** Answers the browser's next confirmation, and checks what it asked. */
export function onConfirm(page: Page, message: RegExp, accept = true) {
  page.once('dialog', async dialog => {
    const text = dialog.message()
    await (accept ? dialog.accept() : dialog.dismiss())
    expect(text).toMatch(message)
  })
}
