import { test, expect } from '@playwright/test'

const password = 'process-recovery-test-password'

test.beforeEach(async ({ context, page }) => {
  await context.route('**/*', route => {
    const url = new URL(route.request().url())
    return ['127.0.0.1', 'localhost'].includes(url.hostname) ? route.continue() : route.abort()
  })
  await page.addInitScript(() => {
    localStorage.setItem('aca_preferences', JSON.stringify({ model: 'groq', region: 'eu-west-1' }))
  })
})

async function login(page) {
  await page.goto('/')
  await page.getByLabel('Username', { exact: true }).fill('operator')
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('button', { name: 'LOGOUT', exact: true })).toBeVisible()
  await expect(page.getByRole('status').filter({ hasText: 'Verified account 111111111111 · eu-west-1' })).toBeVisible()
}

async function jobs(page) {
  const response = await page.request.get('/jobs')
  expect(response.ok()).toBeTruthy()
  return (await response.json()).jobs
}

test('login errors, review after reload, approval and logout', async ({ page }) => {
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  await page.goto('/')
  await page.getByLabel('Username', { exact: true }).fill('operator')
  await page.getByLabel('Password', { exact: true }).fill('incorrect-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('alert')).toHaveText('Invalid credentials')
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue('')
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('button', { name: 'LOGOUT', exact: true })).toBeVisible()
  await page.reload()
  await expect(page.getByRole('button', { name: 'LOGOUT', exact: true })).toBeVisible()

  let proposalJob
  for (const job of await jobs(page)) {
    const detail = await (await page.request.get(`/jobs/${job.job_id}`)).json()
    if (detail.result?.status === 'awaiting_approval') { proposalJob = job; break }
  }
  expect(proposalJob).toBeTruthy()
  await page.getByRole('article', { name: `Job ${proposalJob.job_id}`, exact: true })
    .getByRole('button', { name: 'View progress and result' }).click()
  const review = page.getByRole('region', { name: 'Review proposed action' })
  await expect(review).toContainText('terraform_apply')
  await expect(review).toContainText('Approval digest:')
  await review.getByRole('button', { name: 'Approve reviewed action' }).click()
  const detail = page.getByRole('region', { name: 'Job detail', exact: true })
  await expect(detail).toContainText('"status": "complete"')
  await expect(detail.getByRole('button', { name: 'Approve reviewed action' })).toHaveCount(0)

  const stored = await page.evaluate(() => ({ ...localStorage }))
  expect(JSON.stringify(stored)).not.toContain(password)
  expect(stored.aca_auth).toBeUndefined()
  expect(stored.agentic_cloud_api_keys).toBeUndefined()
  await page.getByRole('button', { name: 'LOGOUT', exact: true }).click()
  await expect(page.getByRole('button', { name: 'Sign in', exact: true })).toBeVisible()
  expect((await page.request.get('/jobs')).status()).toBe(401)
  expect(errors).toEqual([])
})

test('interrupted outcome is inspected and reconciled without stale error', async ({ page }) => {
  const errors = []
  page.on('pageerror', error => errors.push(error.message))
  await login(page)
  const interrupted = (await jobs(page)).find(job => job.status === 'reconciliation_required')
  expect(interrupted).toBeTruthy()
  await page.getByRole('article', { name: `Job ${interrupted.job_id}`, exact: true })
    .getByRole('button', { name: 'View progress and result' }).click()
  const detail = page.getByRole('region', { name: 'Job detail', exact: true })
  await expect(detail).toContainText('Worker heartbeat expired')
  await detail.getByRole('button', { name: 'Inspect execution outcome' }).click()
  await expect(detail.getByText('Runner has a durable successful outcome. Review and confirm to restore completion.', { exact: true })).toBeVisible()
  await detail.getByRole('button', { name: 'Confirm reviewed completion' }).click()
  await expect(detail).toContainText(`${interrupted.job_id} · complete`)
  await expect(detail).toContainText('Completion reconciled')
  await expect(detail).not.toContainText('Worker heartbeat expired')
  await expect(detail.getByRole('button', { name: 'Inspect execution outcome' })).toHaveCount(0)
  await detail.screenshot({ path: 'test-results/reconciled-job.png' })
  expect(errors).toEqual([])
})
