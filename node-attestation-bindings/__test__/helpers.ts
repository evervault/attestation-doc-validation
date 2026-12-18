import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'

import type * as Bindings from '../index'

export type BindingsModule = typeof Bindings
export type Pcrs = Bindings.NodePcRs
export type PcrKey = 'pcr0' | 'pcr1' | 'pcr2' | 'pcr8'

export const PCR_KEYS: readonly PcrKey[] = ['pcr0', 'pcr1', 'pcr2', 'pcr8']

// How a worker_thread in the worker tests ends: it exits by itself, or it
// stays busy and the parent has to call worker.terminate().
export type Teardown = 'natural-exit' | 'terminate'

const PACKAGE_NAME = '@evervault/attestation-bindings'

// Tests are compiled into test-dist/, so walk up to the package root instead of
// relying on a fixed relative path.
function findPackageRoot(start: string): string {
  let dir = start
  for (;;) {
    const manifest = join(dir, 'package.json')
    if (existsSync(manifest) && JSON.parse(readFileSync(manifest, 'utf8')).name === PACKAGE_NAME) {
      return dir
    }
    const parent = dirname(dir)
    if (parent === dir) {
      throw new Error(`Could not find the ${PACKAGE_NAME} package root above ${start}`)
    }
    dir = parent
  }
}

export const PACKAGE_ROOT = findPackageRoot(__dirname)
export const REPO_ROOT = resolve(PACKAGE_ROOT, '..')

/**
 * The entry point under test. Defaults to the local index.js. Set
 * ATTESTATION_BINDINGS_ENTRY to run the same suite against an installed copy of
 * the published package (see scripts/pack-smoke.ts).
 */
export const BINDINGS_ENTRY = process.env.ATTESTATION_BINDINGS_ENTRY ?? join(PACKAGE_ROOT, 'index.js')

export function loadBindings(): BindingsModule {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return require(BINDINGS_ENTRY) as BindingsModule
}

function readRepoFile(relativePath: string): Buffer {
  const raw = readFileSync(join(REPO_ROOT, relativePath))
  if (!relativePath.endsWith('.pem')) {
    return raw
  }
  return pemToDer(raw.toString('utf8'))
}

export function pemToDer(pem: string): Buffer {
  const body = pem
    .split('\n')
    .filter((line) => line.length > 0 && !line.startsWith('-----'))
    .join('')
  return Buffer.from(body, 'base64')
}

export function derToPem(der: Buffer): string {
  const lines = der.toString('base64').match(/.{1,64}/g) ?? []
  return ['-----BEGIN CERTIFICATE-----', ...lines, '-----END CERTIFICATE-----', ''].join('\n')
}

interface RawSpec {
  cert: string
  attestationDoc: string
  pcrs: Pcrs
  isAttestationDocValid: boolean
  shouldPcrsMatch: boolean
}

export interface Spec {
  name: string
  cert: Buffer
  attestationDoc: Buffer
  pcrs: Required<Pick<Pcrs, PcrKey>>
  expected: boolean
}

export function loadSpecs(suite: 'ga'): Spec[] {
  const dir = join(REPO_ROOT, 'test-specs', suite)
  return readdirSync(dir)
    .filter((name) => name.endsWith('.json'))
    .map((name) => {
      const raw = JSON.parse(readFileSync(join(dir, name), 'utf8')) as RawSpec
      const pcrs = raw.pcrs
      for (const key of PCR_KEYS) {
        if (typeof pcrs[key] !== 'string') {
          throw new Error(`${name}: expected ${key} to be a string`)
        }
      }
      return {
        name,
        cert: readRepoFile(raw.cert),
        attestationDoc: Buffer.from(readRepoFile(raw.attestationDoc).toString('utf8'), 'base64'),
        pcrs: pcrs as Spec['pcrs'],
        expected: raw.isAttestationDocValid && raw.shouldPcrsMatch,
      }
    })
}

/** The known-good GA fixture: a valid doc, its cert, and the PCRs it contains. */
export function loadValidFixture(): Spec {
  const spec = loadSpecs('ga').find((s) => s.name === 'valid_attestation_doc_ga.json')
  if (!spec || !spec.expected) {
    throw new Error('valid_attestation_doc_ga.json is missing or no longer marked valid')
  }
  return spec
}

/** A cert for a different enclave, which does not embed the GA attestation doc. */
export function loadOtherCert(): Buffer {
  return readRepoFile('test-data/beta/non-debug-cert-containing-attestation-document-18-1-23-der.crt')
}

/** Change the first hex digit, so the value keeps its length but no longer matches. */
export function flipHex(value: string): string {
  const first = value[0] === '0' ? '1' : '0'
  return first + value.slice(1)
}

/** Return a copy of the buffer with one byte inverted. */
export function flipByte(buf: Buffer, index: number): Buffer {
  const copy = Buffer.from(buf)
  copy[index] = copy[index]! ^ 0xff
  return copy
}

/**
 * Copy the buffer into a larger ArrayBuffer at a non-zero offset. Native code
 * that ignores byteOffset or byteLength reads the wrong bytes.
 */
export function asOffsetView(buf: Buffer, offset = 7): Buffer {
  const backing = Buffer.alloc(buf.length + offset * 2, 0xaa)
  buf.copy(backing, offset)
  return backing.subarray(offset, offset + buf.length)
}

export type Outcome = 'true' | 'false' | 'threw'

/** Run a call and record the outcome. A throw counts as a rejection. */
export function outcome(fn: () => unknown): Outcome {
  try {
    const result = fn()
    if (result === true) return 'true'
    if (result === false) return 'false'
    throw new Error(`attestEnclave returned a non-boolean: ${String(result)}`)
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('attestEnclave returned a non-boolean')) {
      throw err
    }
    return 'threw'
  }
}
