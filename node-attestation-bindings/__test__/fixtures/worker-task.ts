// Runs inside a worker_thread: load the addon, attest the valid fixture, and
// report the result to the parent.
import { parentPort, workerData } from 'node:worker_threads'

import { loadBindings, loadValidFixture } from '../helpers'

interface TaskData {
  stayAlive: boolean
}

const { stayAlive } = workerData as TaskData
const { attestEnclave } = loadBindings()
const fx = loadValidFixture()

parentPort!.postMessage(attestEnclave(fx.cert, [fx.pcrs], fx.attestationDoc))

if (stayAlive) {
  // Keep the event loop busy so the parent has to call terminate().
  setInterval(() => {}, 1000)
}
