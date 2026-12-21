// worker_threads regression tests.
//
// napi-rs 2.x segfaulted when a worker_thread that had loaded the addon was torn
// down (exit 139 from a raw process, 129 under yarn). Customers hit this when they
// load the SDK inside a worker pool. Each scenario runs in a child process, so a
// crash or hang fails the test and does not take down the test runner.
//
// These tests do not depend on the clock: each worker's result must match the
// result from the main thread, whatever that result is.
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import test from 'ava'

import { loadBindings, loadValidFixture } from './helpers.js'

const HOST = join(dirname(fileURLToPath(import.meta.url)), 'fixtures', 'worker-host.js')
const TIMEOUT_MS = 60_000

const { attestEnclave } = loadBindings()
const fx = loadValidFixture()
const expected = attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc)

const scenarios = ['natural-exit', 'terminate', 'main-thread-first', 'repeated-rounds'] as const

for (const scenario of scenarios) {
  test(`addon survives worker_thread teardown: ${scenario}`, (t) => {
    const child = spawnSync(process.execPath, [HOST, scenario], {
      encoding: 'utf8',
      env: process.env,
      timeout: TIMEOUT_MS,
    })

    const diagnostics = `status=${child.status} signal=${child.signal}\nstdout:\n${child.stdout}\nstderr:\n${child.stderr}`

    if (child.error && (child.error as NodeJS.ErrnoException).code === 'ETIMEDOUT') {
      t.fail(`child process hung for more than ${TIMEOUT_MS}ms\n${diagnostics}`)
      return
    }
    t.is(child.signal, null, `child process was killed by a signal (a native crash)\n${diagnostics}`)
    t.is(child.status, 0, `child process exited with a non-zero code\n${diagnostics}`)

    const lastLine = child.stdout.trim().split('\n').pop() ?? ''
    const { results } = JSON.parse(lastLine) as { results: boolean[] }
    t.true(results.length > 0)
    t.deepEqual(
      results,
      results.map(() => expected),
      'a worker_thread got a different attestation result from the main thread',
    )
  })
}
