import { defineConfig } from '@playwright/test'
import process from 'node:process'

const port = Number(process.env.ACA_BROWSER_PORT || 4173)
const baseURL = `http://127.0.0.1:${port}`

export default defineConfig({
  testDir: './e2e',
  fullyParallel: false,
  workers: 1,
  retries: 0,
  timeout: 45_000,
  expect: { timeout: 10_000 },
  use: {
    baseURL,
    viewport: { width: 1440, height: 1000 },
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
    launchOptions: process.env.ACA_CHROMIUM_PATH
      ? { executablePath: process.env.ACA_CHROMIUM_PATH } : {},
  },
  webServer: {
    command: 'node e2e/server.mjs',
    url: baseURL,
    reuseExistingServer: false,
    timeout: 90_000,
    gracefulShutdown: { signal: 'SIGTERM', timeout: 15_000 },
  },
})
