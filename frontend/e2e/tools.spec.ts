import { readFileSync } from 'node:fs'
import type { Page } from '@playwright/test'
import { expect, field, openPage, Permission, signIn, test, unique } from './fixtures.ts'

const file = (name: string, content: string) => ({ name, mimeType: 'text/plain', buffer: Buffer.from(content) })

/** Opens a secret, reveals its value, and returns to the vault. */
async function reveal(page: Page, secret: { id: string; value: string }) {
  await page.goto(`/secrets/${secret.id}`)
  await page.getByRole('button', { name: 'Reveal' }).click()
  await expect(page.getByLabel('Secret value', { exact: true })).toHaveValue(secret.value)
  await page.goto('/')
}

test('imports a CSV file after a check, and skips what is already there', async ({ page, vault, admin }) => {
  const folder = await vault.folder()
  const name = unique('imported')
  const csv = [
    'name,username,password,url,notes,folder,tags,owner',
    `${name}-1,alice,"pass, with comma",https://example.com,some notes,Web/Shops,a;b,x`,
    `${name}-2,bob,second,,,,,x`,
    `${name}-3,,,,,,,x`,
  ].join('\n')
  await signIn(page, admin)
  await openPage(page, 'Import')
  const choose = async () => {
    await page.locator('input[type=file]').setInputFiles(file('passwords.csv', csv))
    await page.locator('select').selectOption(folder.id)
    await page.getByRole('button', { name: 'Check file' }).click()
  }
  await choose()
  await expect(page.getByText('2 secrets will be imported.')).toBeVisible()
  await expect(page.getByText('2 new folders')).toBeVisible()
  await expect(page.getByText('line 4: it has no password or notes')).toBeVisible()
  await expect(page.getByText('Columns not imported: owner.')).toBeVisible()
  await page.getByRole('button', { name: 'Import 2 secrets' }).click()
  await expect(page.getByRole('status')).toContainText('Imported 2 secrets.')

  await page.getByRole('button', { name: 'Import another file' }).click()
  await choose()
  await expect(page.getByText('0 secrets will be imported. 2 entries already in the vault will be left alone.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Import 0 secrets' })).toBeDisabled()

  await page.getByRole('link', { name: '← Vault' }).click()
  await page.getByPlaceholder('Search secrets...').fill(`${name}-1`)
  await page.getByRole('heading', { name: `${name}-1` }).click()
  await expect(page.getByText('some notes')).toBeVisible()
  await expect(page.getByText('#a')).toBeVisible()
  await page.getByRole('button', { name: 'Reveal' }).click()
  await expect(page.getByLabel('Secret value', { exact: true })).toHaveValue('pass, with comma')
})

test('imports KeePass XML, and explains files it cannot read', async ({ page, vault, admin }) => {
  const folder = await vault.folder()
  const name = unique('keepass')
  const text = (key: string, value: string) => `<String><Key>${key}</Key><Value>${value}</Value></String>`
  const keepass = `<?xml version="1.0"?><KeePassFile><Root><Group><Name>DB</Name><Entry>${
    text('Title', name)}${text('UserName', 'carol')}${text('Password', 'from keepass')}</Entry></Group></Root></KeePassFile>`
  await signIn(page, admin)
  await openPage(page, 'Import')
  const check = async (content: string) => {
    await page.locator('input[type=file]').setInputFiles(file('export.xml', content))
    await page.locator('select').selectOption(folder.id)
    await page.getByRole('button', { name: 'Check file' }).click()
  }
  await check('title,username\nx,y')
  await expect(page.getByRole('alert')).toContainText('No "password" column found.')
  await check('<html></html>')
  await expect(page.getByRole('alert')).toHaveText('This is not a KeePass 2 XML export.')
  await check(keepass)
  await page.getByRole('button', { name: 'Import 1 secret' }).click()
  await expect(page.getByRole('status')).toContainText('Imported 1 secret.')
  await expect(page.getByRole('status')).toContainText('delete it')
})

test('splits long lists into pages', async ({ page, vault, admin }) => {
  const folder = await vault.folder()
  const rows = Array.from({ length: 60 }, (_, i) => `item-${String(i + 1).padStart(2, '0')},value`)
  await vault.call('POST', '/import', { content: ['name,password', ...rows].join('\n'), folderId: folder.id, dryRun: false })
  const results = page.getByRole('heading', { level: 3 })
  await signIn(page, admin)
  await page.getByRole('button', { name: folder.name }).click()
  await expect(page.getByText('Page 1 of 2 (60 in total)')).toBeVisible()
  await expect(results).toHaveCount(50)
  await page.getByRole('button', { name: 'Next' }).click()
  await expect(results).toHaveCount(10)
  await expect(results.last()).toHaveText('item-60')
  await expect(page.getByRole('button', { name: 'Next' })).toBeDisabled()
  await page.getByPlaceholder('Search secrets...').fill('item-0')
  await expect(results).toHaveCount(9)
})

test('records secret use in the audit log, which checks out and exports', async ({ page, vault, admin }) => {
  const secret = await vault.secret((await vault.folder()).id)
  await signIn(page, admin)
  await reveal(page, secret)
  await openPage(page, 'Audit Log')
  const viewed = page.getByRole('row').filter({ hasText: secret.id.slice(0, 8) })
  await expect(viewed.filter({ hasText: 'SecretCreated' })).toBeVisible()
  await expect(viewed.filter({ hasText: 'SecretViewed' })).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: admin.username }).filter({ hasText: 'AuthLogin' }).first()).toBeVisible()
  await expect(page.locator('body')).not.toContainText(secret.value)

  await page.getByRole('button', { name: 'Check for tampering' }).click()
  await expect(page.getByRole('status')).toContainText('No tampering found.')

  const download = page.waitForEvent('download')
  await page.getByRole('button', { name: 'Export CSV' }).click()
  const csv = readFileSync(await (await download).path(), 'utf8')
  expect(csv).toContain('id,event_time,action,actor_username')
  expect(csv).toMatch(new RegExp(`SecretViewed,.*${admin.id},Secret,${secret.id}`))
  expect(csv).not.toContain(secret.value)
})

test('the audit log names who viewed a secret', async ({ page, vault, admin }) => {
  const secret = await vault.secret((await vault.folder()).id)
  await signIn(page, admin)
  await reveal(page, secret)
  await openPage(page, 'Audit Log')
  await expect(page.getByRole('row').filter({ hasText: secret.id.slice(0, 8) }).filter({ hasText: 'SecretViewed' }))
    .toContainText(admin.username)
})

test('API tokens do only what their scope allows, until revoked', async ({ page, request, vault }) => {
  const folder = await vault.folder()
  const secret = await vault.secret(folder.id)
  const role = await vault.role(folder.id, Permission.View | Permission.Change)
  const user = await vault.user({ roleId: role.id })
  await signIn(page, user)
  await openPage(page, 'Account security')
  await expect(page.getByText('No API tokens.')).toBeVisible()
  await expect(field(page, 'scope').getByRole('option')).toHaveText(['read secrets', 'read and change secrets'])

  const create = async (name: string, scope: string) => {
    await field(page, 'name').fill(name)
    await field(page, 'scope').selectOption(scope)
    await page.getByRole('button', { name: 'Create token' }).click()
    const created = page.getByRole('status').filter({ hasText: name })
    const token = await created.locator('code').innerText()
    await created.getByRole('button', { name: 'Done' }).click()
    return async (method: string, url: string, data?: unknown) =>
      (await request.fetch(`/api/v1${url}`, { method, data, headers: { 'X-Api-Token': token } })).status()
  }
  const reader = await create('reader', 'Read')
  const writer = await create('writer', 'ReadWrite')
  const rename = { name: unique('renamed') }
  expect(await reader('GET', `/secrets/${secret.id}/value`)).toBe(200)
  expect(await reader('PUT', `/secrets/${secret.id}`, rename)).toBe(403)
  expect(await writer('PUT', `/secrets/${secret.id}`, rename)).toBe(200)
  expect(await writer('GET', `/users/${user.id}`)).toBe(403)

  const row = page.locator('div').filter({ hasText: /^reader \(read\)/ }).last()
  await row.getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByText('reader (read) — revoked')).toBeVisible()
  expect(await reader('GET', `/secrets/${secret.id}/value`)).toBe(401)
  expect(await writer('GET', `/secrets/${secret.id}/value`)).toBe(200)
})
