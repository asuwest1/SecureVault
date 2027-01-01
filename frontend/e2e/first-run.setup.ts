import { writeFileSync } from 'node:fs'
import { expect, field, openPage, signIn, strongPassword, test, tokenFile } from './fixtures.ts'

test('the setup wizard creates the first administrator, once', async ({ page, request }) => {
  const root = { id: '', username: 'root-admin', password: strongPassword() }
  const next = page.getByRole('button', { name: 'Next' })

  await page.goto('/setup')
  await page.getByRole('button', { name: 'Begin Setup' }).click()

  await test.step('refuses a weak password and a mismatch', async () => {
    await field(page, 'adminUsername').fill(root.username)
    await field(page, 'adminEmail').fill('root@example.com')
    await field(page, 'adminPassword').fill('short')
    await field(page, 'confirmPassword').fill('short')
    await next.click()
    await expect(page.getByText('At least 12 characters')).toBeVisible()
    await field(page, 'adminPassword').fill(root.password)
    await next.click()
    await expect(page.getByText("Passwords don't match")).toBeVisible()
  })

  await field(page, 'confirmPassword').fill(root.password)
  await next.click()
  await expect(page.getByText(root.username)).toBeVisible()
  await expect(page.getByText('root@example.com')).toBeVisible()
  await page.getByRole('button', { name: 'Initialize SecureVault' }).click()
  await expect(page.getByRole('heading', { name: 'Setup Complete' })).toBeVisible()
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page).toHaveURL('/login')

  await test.step('cannot be run again', async () => {
    const again = await request.post('/api/v1/setup/initialize', {
      data: { adminUsername: 'intruder', adminEmail: 'intruder@example.com', adminPassword: strongPassword() },
    })
    expect(again.status()).toBe(410)
  })

  await test.step('makes the Admin token the other tests use', async () => {
    await signIn(page, root)
    await openPage(page, 'Account security')
    await field(page, 'name').fill('e2e')
    await field(page, 'scope').selectOption('Admin')
    await page.getByRole('button', { name: 'Create token' }).click()
    writeFileSync(tokenFile, await page.getByRole('status').locator('code').innerText(), { mode: 0o600 })
  })
})
