// Child-process entry point for worker.spec.ts.
//
// napi-rs 2.x crashed (SIGSEGV) or hung when a worker_thread that had loaded
// the addon was torn down. That kills the whole process, so the scenarios run
// in a child process and the test checks how the child exited.
//
// Usage: node worker-host.js <scenario>
// Prints one JSON line on success: {"results":[true,false,...]}
import { join } from 'node:path'
import { Worker } from 'node:worker_threads'

import { loadBindings, loadValidFixture, type Teardown } from '../helpers'

type Scenario = 'natural-exit' | 'terminate' | 'main-thread-first' | 'repeated-rounds'

const TASK = join(__dirname, 'worker-task.js')

function runWorker(teardown: Teardown): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const worker = new Worker(TASK, { workerData: { teardown } })
    let result: boolean | undefined
    worker.once('message', (value: boolean) => {
      result = value
      if (teardown === 'terminate') {
        void worker.terminate()
      }
    })
    worker.once('error', reject)
    worker.once('exit', (code) => {
      if (result === undefined) {
        reject(new Error(`worker exited with code ${code} before it reported a result`))
      } else if (teardown === 'natural-exit' && code !== 0) {
        reject(new Error(`worker exited with code ${code}`))
      } else {
        resolve(result)
      }
    })
  })
}

function runConcurrently(count: number, teardown: Teardown): Promise<boolean[]> {
  return Promise.all(Array.from({ length: count }, () => runWorker(teardown)))
}

async function run(scenario: Scenario): Promise<boolean[]> {
  switch (scenario) {
    case 'natural-exit':
      return runConcurrently(8, 'natural-exit')
    case 'terminate':
      return runConcurrently(8, 'terminate')
    case 'main-thread-first': {
      const { attestEnclave } = loadBindings()
      const fx = loadValidFixture()
      const mainResult = attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc)
      return [mainResult, ...(await runConcurrently(4, 'natural-exit'))]
    }
    case 'repeated-rounds': {
      const results: boolean[] = []
      for (let round = 0; round < 5; round++) {
        results.push(...(await runConcurrently(4, round % 2 === 1 ? 'terminate' : 'natural-exit')))
      }
      return results
    }
    default:
      throw new Error(`unknown scenario: ${String(scenario)}`)
  }
}

run(process.argv[2] as Scenario).then(
  (results) => {
    process.stdout.write(`${JSON.stringify({ results })}\n`)
  },
  (err: unknown) => {
    console.error(err)
    process.exitCode = 1
  },
)
