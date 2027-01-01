import { expect, openPage, setUpMfa, signIn, strongPassword, submitLogin, test, totp } from './fixtures.ts'

test('sends visitors who are not signed in to the sign-in page', async ({ page }) => {
  for (const url of ['/', '/secrets/new', '/trash', '/audit', '/admin/users', '/account/security']) {
    await page.goto(url)
    await expect(page, url).toHaveURL('/login')
  }
})

test('refuses wrong credentials without saying which part was wrong', async ({ page, vault }) => {
  const user = await vault.user()
  await page.goto('/login')
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page.getByText('Username is required')).toBeVisible()
  await expect(page.getByText('Password is required')).toBeVisible()

  await submitLogin(page, { username: user.username, password: 'wrong' })
  await expect(page.getByRole('alert')).toHaveText('Invalid credentials.')
  await submitLogin(page, { username: 'nobody-here', password: 'wrong' })
  await expect(page.getByRole('alert')).toHaveText('Invalid credentials.')
  await expect(page).toHaveURL('/login')
})

test('keeps the session over a reload, and ends it on sign-out', async ({ page, vault, context }) => {
  const user = await vault.user()
  await signIn(page, user)
  await page.reload()
  await expect(page.getByText(`Welcome, ${user.username}`)).toBeVisible()

  const cookie = (await context.cookies()).find(c => c.name === 'refresh_token')
  expect(cookie).toMatchObject({ httpOnly: true, secure: true, sameSite: 'Strict' })
  expect(await page.evaluate(() => localStorage.length + sessionStorage.length)).toBe(0)

  await page.getByRole('button', { name: 'Sign Out' }).click()
  await expect(page).toHaveURL('/login')
  await page.goto('/')
  await expect(page).toHaveURL('/login')
})

test('locks an account after five wrong passwords, until an administrator unlocks it', async ({ page, browser, vault, admin, address }) => {
  const user = await vault.user()
  await page.goto('/login')
  for (let i = 0; i < 5; i++) {
    const answer = page.waitForResponse('**/auth/login')
    await submitLogin(page, { username: user.username, password: 'wrong' })
    expect((await answer).status()).toBe(401)
    await expect(page.getByRole('button', { name: 'Sign In' })).toBeEnabled()
  }
  const answer = page.waitForResponse('**/auth/login')
  await submitLogin(page, user)
  expect((await answer).status(), 'the right password, while locked').toBe(401)
  await expect(page.getByRole('alert')).toHaveText('Invalid credentials.')

  const adminContext = await browser.newContext({ extraHTTPHeaders: { 'X-Forwarded-For': address } })
  const adminPage = await adminContext.newPage()
  await signIn(adminPage, admin)
  await openPage(adminPage, 'Users')
  const row = adminPage.getByRole('row').filter({ hasText: user.username })
  await expect(row.getByText('Locked')).toBeVisible()
  await row.getByRole('button', { name: 'Unlock' }).click()
  await expect(adminPage.getByRole('status')).toHaveText(`${user.username} is unlocked.`)
  await expect(row.getByText('Locked')).toBeHidden()
  await adminContext.close()

  await signIn(page, user)
})

test('limits sign-in attempts to ten a minute per address', async ({ request }) => {
  const attempt = () => request.post('/api/v1/auth/login', { data: { username: 'nobody-here', password: 'wrong' } })
  for (let i = 0; i < 10; i++) expect((await attempt()).status()).toBe(401)
  expect((await attempt()).status()).toBe(429)
})

test('signs out after 15 idle minutes', async ({ page, vault }) => {
  const user = await vault.user()
  await page.clock.install()
  await signIn(page, user)
  await page.clock.runFor('14:30')
  await expect(page.getByText(`Welcome, ${user.username}`)).toBeVisible()
  const signedOut = page.waitForResponse('**/auth/logout')
  await page.clock.runFor('00:31')
  expect((await signedOut).ok()).toBe(true)
  await expect(page).toHaveURL('/login')
  await page.reload()
  await expect(page).toHaveURL('/login')
})

test('signs out on waking after a long sleep', async ({ page, vault }) => {
  const user = await vault.user()
  await page.clock.install()
  await signIn(page, user)
  const signedOut = page.waitForResponse('**/auth/logout')
  // Moves the clock without running timers, as sleeping does
  await page.clock.setSystemTime(Date.now() + 60 * 60_000)
  await page.mouse.move(300, 300)
  expect((await signedOut).ok()).toBe(true)
  await expect(page).toHaveURL('/login')
})

test('keeps an active user signed in for longer than 15 minutes', async ({ page, vault }) => {
  const user = await vault.user()
  await page.clock.install()
  await signIn(page, user)
  let signedOut = false
  page.on('request', r => { signedOut ||= r.url().endsWith('/auth/logout') })
  for (let i = 0; i < 4; i++) {
    await page.clock.runFor('05:00')
    await page.mouse.move(200 + i * 10, 200)
  }
  expect(signedOut, 'the idle timer ran out').toBe(false)
  // Only the browser's clock has moved, so stand in for the server refusing the expired token
  await page.route('**/secrets/deleted?*', route => route.fulfill({ status: 401 }), { times: 1 })
  const refreshed = page.waitForResponse('**/auth/refresh')
  await openPage(page, 'Trash')
  await expect(page.getByRole('heading', { name: 'Trash' })).toBeVisible()
  expect((await refreshed).ok()).toBe(true)
  await expect(page.getByText('Nothing to restore.')).toBeVisible()
})

test('asks for a second factor, and takes each code once', async ({ page, vault }) => {
  const user = await vault.user()
  await signIn(page, user)
  await openPage(page, 'Account security')
  const { secret, recoveryCodes } = await setUpMfa(page)
  await expect(page.getByText('MFA is enabled. 10 recovery codes left.')).toBeVisible()
  await page.getByRole('link', { name: '← Vault' }).click()

  const signOutAndBackIn = async () => {
    await page.getByRole('button', { name: 'Sign Out' }).click()
    await submitLogin(page, user)
    await expect(page.getByText('Enter your MFA code')).toBeVisible()
  }
  const enter = async (code: string) => {
    await page.getByLabel(/Code from your app/).fill(code)
    await page.getByRole('button', { name: 'Verify' }).click()
  }

  await signOutAndBackIn()
  const code = totp(secret, 1)
  await enter(code)
  await expect(page.getByText(`Welcome, ${user.username}`)).toBeVisible()

  await signOutAndBackIn()
  await enter(code)
  await expect(page.getByRole('alert'), 'the same code again').toHaveText('Invalid MFA code.')
  await enter(recoveryCodes[0])
  await expect(page.getByText(`Welcome, ${user.username}`)).toBeVisible()

  await signOutAndBackIn()
  await enter(recoveryCodes[0])
  await expect(page.getByRole('alert'), 'the same recovery code again').toHaveText('Invalid MFA code.')
  await enter(recoveryCodes[1].toLowerCase())
  await expect(page.getByText(`Welcome, ${user.username}`)).toBeVisible()
})

test('a password change needs the current one and ends other sessions', async ({ page, browser, vault, address }) => {
  const user = await vault.user()
  const other = await browser.newContext({ extraHTTPHeaders: { 'X-Forwarded-For': address } })
  const otherPage = await other.newPage()
  await signIn(otherPage, user)
  await signIn(page, user)

  const change = async (current: string, next: string, confirmation = next) => {
    await page.getByLabel('Current password').fill(current)
    await page.getByLabel('New password', { exact: true }).fill(next)
    await page.getByLabel('Confirm new password').fill(confirmation)
    await page.getByRole('button', { name: 'Change password' }).click()
  }
  await openPage(page, 'Account security')
  const password = strongPassword()
  await change(user.password, password, 'something else')
  await expect(page.getByRole('alert')).toHaveText("New passwords don't match.")
  await change('wrong', password)
  await expect(page.getByRole('alert')).toHaveText('Current password is incorrect.')
  await change(user.password, user.password)
  await expect(page.getByRole('alert')).toHaveText('New password must be different from the current one.')
  await change(user.password, password)
  await expect(page.getByRole('status')).toHaveText('Password changed. Other sessions have been signed out.')

  await otherPage.reload()
  await expect(otherPage).toHaveURL('/login')
  await submitLogin(otherPage, user)
  await expect(otherPage.getByRole('alert')).toHaveText('Invalid credentials.')
  await signIn(otherPage, { ...user, password })
  await other.close()
})

test('shows a page for unknown addresses', async ({ page }) => {
  await page.goto('/no/such/page')
  await expect(page.getByText('Page not found')).toBeVisible()
})
