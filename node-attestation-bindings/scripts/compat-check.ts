// Behaviour diff against a published release.
//
// Loads a baseline binary (normally the latest release from npm) next to the
// binary under test, runs the same corpus of inputs through both, and fails if
// any outcome (true / false / threw) changed, unless the change is on the
// ALLOWED_CHANGES list below. Every intended behaviour change must be listed
// there, so each one is reviewed.
//
// Run it with the clock faked (scripts/with-faketime.sh), so that the valid
// fixture attests and the corpus tests real accept/reject decisions.
//
// Usage: node test-dist/scripts/compat-check.js --baseline <path/to/baseline.node> [--candidate <path>]
import { readdirSync } from 'node:fs'
import { join, resolve } from 'node:path'

import {
  PACKAGE_ROOT,
  PCR_KEYS,
  asOffsetView,
  derToPem,
  flipByte,
  flipHex,
  loadOtherCert,
  loadValidFixture,
  outcome,
  type BindingsModule,
  type Outcome,
} from '../__test__/helpers'

interface AllowedChange {
  from: Outcome
  to: Outcome
  why: string
}

// Intended differences from the baseline, keyed by case name.
const NON_BUFFER_THROWS: AllowedChange = {
  from: 'false',
  to: 'threw',
  why: 'napi-rs 3 with #[napi(strict)] throws on a non-Buffer argument; napi-rs 2 returned false (and aborted the process on Node 18).',
}
const ALLOWED_CHANGES: Record<string, AllowedChange> = {
  'cert is a string': NON_BUFFER_THROWS,
  'cert is undefined': NON_BUFFER_THROWS,
  'cert is a number': NON_BUFFER_THROWS,
  'cert is a plain object': NON_BUFFER_THROWS,
  'cert is an ArrayBuffer': NON_BUFFER_THROWS,
  'doc is a string': NON_BUFFER_THROWS,
  'doc is undefined': NON_BUFFER_THROWS,
  'doc is a number': NON_BUFFER_THROWS,
  'doc is a plain object': NON_BUFFER_THROWS,
  'doc is an ArrayBuffer': NON_BUFFER_THROWS,
  'missing doc argument': NON_BUFFER_THROWS,
}

type Call = (attest: (...args: unknown[]) => unknown) => unknown

function corpus(): Array<[string, Call]> {
  const fx = loadValidFixture()
  const { cert, attestationDoc: doc, pcrs } = fx
  const cases: Array<[string, Call]> = [
    ['valid', (a) => a(cert, [pcrs], doc)],
    ['empty PCR list', (a) => a(cert, [], doc)],
    ['PCR set with no values', (a) => a(cert, [{}], doc)],
    ['PCR value undefined', (a) => a(cert, [{ ...pcrs, pcr0: undefined }], doc)],
    ['PCR value null', (a) => a(cert, [{ ...pcrs, pcr0: null }], doc)],
    ['PCR value is a number', (a) => a(cert, [{ ...pcrs, pcr0: 0 }], doc)],
    ['hashAlgorithm and unknown keys', (a) => a(cert, [{ ...pcrs, hashAlgorithm: 'x', extra: 1 }], doc)],
    ['PCR list is a single object', (a) => a(cert, pcrs, doc)],
    ['PCR list contains null', (a) => a(cert, [null], doc)],
    ['second PCR set matches', (a) => a(cert, [{ ...pcrs, pcr0: flipHex(pcrs.pcr0) }, pcrs], doc)],
    ['no PCR set matches', (a) => a(cert, [{ ...pcrs, pcr0: flipHex(pcrs.pcr0) }, { ...pcrs, pcr8: flipHex(pcrs.pcr8) }], doc)],
    ['PCR value too long', (a) => a(cert, [{ ...pcrs, pcr0: `${pcrs.pcr0}00` }], doc)],
    ['PCR value empty string', (a) => a(cert, [{ ...pcrs, pcr8: '' }], doc)],
    ['doc truncated', (a) => a(cert, [pcrs], doc.subarray(0, doc.length - 1))],
    ['doc with trailing byte', (a) => a(cert, [pcrs], Buffer.concat([doc, Buffer.from([0])]))],
    ['doc empty', (a) => a(cert, [pcrs], Buffer.alloc(0))],
    ['doc as base64 text', (a) => a(cert, [pcrs], Buffer.from(doc.toString('base64')))],
    ['cert from another enclave', (a) => a(loadOtherCert(), [pcrs], doc)],
    ['cert truncated', (a) => a(cert.subarray(0, cert.length - 1), [pcrs], doc)],
    ['cert empty', (a) => a(Buffer.alloc(0), [pcrs], doc)],
    ['cert PEM-encoded', (a) => a(Buffer.from(derToPem(cert)), [pcrs], doc)],
    ['cert signature corrupted', (a) => a(flipByte(cert, cert.length - 1), [pcrs], doc)],
    ['Buffers are offset views', (a) => a(asOffsetView(cert), [pcrs], asOffsetView(doc))],
    ['cert is a Uint8Array', (a) => a(new Uint8Array(cert), [pcrs], doc)],
    ['doc is a Uint8Array', (a) => a(cert, [pcrs], new Uint8Array(doc))],
    ['missing doc argument', (a) => a(cert, [pcrs])],
  ]
  for (const key of PCR_KEYS) {
    cases.push([`wrong ${key}`, (a) => a(cert, [{ ...pcrs, [key]: flipHex(pcrs[key]) }], doc)])
    cases.push([`only ${key}, correct`, (a) => a(cert, [{ [key]: pcrs[key] }], doc)])
    cases.push([`only ${key}, wrong`, (a) => a(cert, [{ [key]: flipHex(pcrs[key]) }], doc)])
  }
  for (const [where, index] of [['start', 0], ['middle', doc.length >> 1], ['end', doc.length - 1]] as const) {
    cases.push([`doc byte flipped at ${where}`, (a) => a(cert, [pcrs], flipByte(doc, index))])
  }
  const nonBuffers: Array<[string, unknown]> = [
    ['a string', 'x'],
    ['undefined', undefined],
    ['a number', 1],
    ['a plain object', {}],
    ['an ArrayBuffer', new ArrayBuffer(8)],
  ]
  for (const [label, value] of nonBuffers) {
    cases.push([`cert is ${label}`, (a) => a(value, [pcrs], doc)])
    cases.push([`doc is ${label}`, (a) => a(cert, [pcrs], value)])
  }
  return cases
}

function loadAddon(path: string): BindingsModule {
  const mod = { exports: {} as BindingsModule }
  process.dlopen(mod, resolve(path))
  return mod.exports
}

function defaultCandidate(): string {
  const binaries = readdirSync(PACKAGE_ROOT).filter((f) => /^evervault-attestation-bindings\..+\.node$/.test(f))
  if (binaries.length !== 1) throw new Error(`pass --candidate: found [${binaries.join(', ')}]`)
  return join(PACKAGE_ROOT, binaries[0]!)
}

function argValue(flag: string): string | undefined {
  const i = process.argv.indexOf(flag)
  return i >= 0 ? process.argv[i + 1] : undefined
}

function main(): void {
  const baselinePath = argValue('--baseline')
  if (!baselinePath) throw new Error('--baseline <path to .node> is required')
  const candidatePath = argValue('--candidate') ?? defaultCandidate()

  const baseline = loadAddon(baselinePath).attestEnclave as unknown as (...args: unknown[]) => unknown
  const candidate = loadAddon(candidatePath).attestEnclave as unknown as (...args: unknown[]) => unknown

  const cases = corpus()
  const unexpected: string[] = []
  const allowed: string[] = []
  const rows: string[] = []
  for (const [name, call] of cases) {
    const before = outcome(() => call(baseline))
    const after = outcome(() => call(candidate))
    rows.push(`  ${name.padEnd(36)} ${before.padEnd(6)} -> ${after}`)
    if (before === after) continue
    const allowance = ALLOWED_CHANGES[name]
    if (allowance && allowance.from === before && allowance.to === after) {
      allowed.push(`  ${name}: ${before} -> ${after} (${allowance.why})`)
    } else {
      unexpected.push(`  ${name}: ${before} -> ${after}`)
    }
  }

  const valid = cases.find(([name]) => name === 'valid')!
  if (outcome(() => valid[1](candidate)) !== 'true') {
    unexpected.push('  the valid fixture did not attest: is the clock faked? (scripts/with-faketime.sh)')
  }

  console.log(`compat-check: baseline  ${baselinePath}\ncompat-check: candidate ${candidatePath}`)
  console.log(`compat-check: ${cases.length} cases (baseline -> candidate)\n${rows.join('\n')}`)
  if (allowed.length > 0) console.log(`compat-check: intended changes:\n${allowed.join('\n')}`)
  if (unexpected.length > 0) {
    console.error(`compat-check: FAIL: unexpected behaviour changes:\n${unexpected.join('\n')}`)
    console.error('If a change is intended, add it to ALLOWED_CHANGES in scripts/compat-check.ts with the reason.')
    process.exit(1)
  }
  console.log('compat-check: OK')
}

main()
