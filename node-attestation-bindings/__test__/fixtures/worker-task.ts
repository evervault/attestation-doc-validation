// Runs inside a worker_thread: load the addon, attest the valid fixture, and
// report the result to the parent.
import { parentPort, workerData } from 'node:worker_threads'

import { loadBindings, loadValidFixture, type Teardown } from '../helpers'

interface TaskData {
  teardown: Teardown
}

const { teardown } = workerData as TaskData
const { attestEnclave } = loadBindings()
const fx = loadValidFixture()

parentPort!.postMessage(attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc))

if (teardown === 'terminate') {
  // Keep this worker's event loop alive, so it can only end when the parent
  // calls worker.terminate().
  setInterval(() => {}, 1000)
}
