import { defineConfig, devices } from '@playwright/test'

const port = Number(process.env.E2E_PORT ?? 5080)
// Must be "localhost": the app answers to no other name, and the browser only accepts
// its Secure cookie over plain HTTP there
const baseURL = `http://localhost:${port}`

export default defineConfig({
  testDir: './e2e',
  outputDir: './e2e/.tmp/results',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [['list'], ['html', { outputFolder: './e2e/.tmp/report', open: 'never' }]],
  use: {
    ...devices['Desktop Chrome'],
    baseURL,
    screenshot: 'only-on-failure',
    trace: 'retain-on-failure',
  },
  projects: [
    { name: 'first-run', testMatch: 'first-run.setup.ts' },
    // Changes a setting that affects every user, so nothing else may be running. Before the rest,
    // because a project is skipped when one it depends on has a failure.
    { name: 'vault-wide', testMatch: '*.global.ts', dependencies: ['first-run'] },
    { name: 'app', testMatch: '*.spec.ts', dependencies: ['vault-wide'] },
  ],
  webServer: {
    command: 'node e2e/server.mjs',
    env: { E2E_PORT: String(port) },
    url: `${baseURL}/api/v1/setup/status`,
    // Every run needs an empty vault, for the setup wizard
    reuseExistingServer: false,
    timeout: 10 * 60_000,
    stdout: 'pipe',
    gracefulShutdown: { signal: 'SIGTERM', timeout: 20_000 },
  },
})
