import { spawn } from 'node:child_process'
import { resolve } from 'node:path'
import process from 'node:process'

const root = resolve(import.meta.dirname, '../..')
const python = process.env.ACA_TEST_PYTHON || resolve(root, '.venv/bin/python')
const child = spawn(python, [resolve(root, 'backend/tests/browser_runtime.py')], {
  cwd: root,
  env: { ...process.env, PYTHONPATH: resolve(root, 'backend'), PYTHONUNBUFFERED: '1' },
  stdio: 'inherit',
})
for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => child.kill(signal))
child.on('error', error => { console.error(error.message); process.exitCode = 1 })
child.on('exit', code => { process.exitCode = code ?? 1 })
