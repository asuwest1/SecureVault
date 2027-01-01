import { expect, onConfirm, openPage, setUpMfa, signIn, submitLogin, test } from './fixtures.ts'

test('MFA can be required for everyone', async ({ page, browser, vault, admin, address }) => {
  const user = await vault.user()
  await signIn(page, admin)
  await openPage(page, 'Sign-in settings')
  const setting = page.getByLabel(/Require MFA for everyone/)
  await expect(setting).not.toBeChecked()
  onConfirm(page, /Require MFA for everyone/)
  await setting.click()
  await expect(page.getByRole('alert'), 'an administrator without MFA').toContainText('MFA')
  await expect(setting).not.toBeChecked()

  await page.goto('/account/security')
  await setUpMfa(page)
  await page.goto('/admin/sign-in')
  try {
    onConfirm(page, /Require MFA for everyone/)
    await setting.click()
    await expect(setting).toBeChecked()

    const context = await browser.newContext({ extraHTTPHeaders: { 'X-Forwarded-For': address } })
    const userPage = await context.newPage()
    await userPage.goto('/login')
    await submitLogin(userPage, user)
    await expect(userPage).toHaveURL('/enroll-mfa')
    await context.close()

    await setting.click()
    await expect(setting).not.toBeChecked()
  } finally {
    await vault.call('PUT', '/settings/sign-in', { requireMfa: false })
  }
  await signIn(page, user)
})
