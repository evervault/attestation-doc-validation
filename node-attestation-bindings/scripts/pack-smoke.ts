// Packaging smoke test: check what a customer installs from npm.
//
//  1. `npm pack` the main package and the host's platform package.
//  2. Check the tarball contents (no stray binaries or sources, nothing missing).
//  3. Install both into an empty consumer project. The main package has no
//     binary, so the loader must find the platform package.
//  4. Load the package with require() and with import.
//  5. Type-check a TypeScript consumer against the published index.d.ts.
//  6. Run the AVA suite against the installed copy.
//
// Usage: node test-dist/scripts/pack-smoke.js [--abi <platform-arch-abi>] [--portable]
//   --abi       which npm/<abi> package to test. Default: the only binary in the package root.
//   --portable  run only the clock-independent specs (for hosts without libfaketime).
import { execFileSync, type ExecFileSyncOptions } from 'node:child_process'
import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

import { PACKAGE_ROOT } from '../__test__/helpers'

const BINARY_PREFIX = 'evervault-attestation-bindings.'
const MAIN_REQUIRED = ['package.json', 'index.js', 'index.d.ts', 'README.md']
const MAIN_FORBIDDEN = [/\.node$/, /^src\//, /^__test__\//, /^test-dist\//, /^scripts\//, /^npm\//, /^Cargo\./, /^\.cargo\//]

interface PackResult {
  filename: string
  files: { path: string }[]
}

function parseArgs(argv: string[]): { abi?: string; portable: boolean } {
  const abiIndex = argv.indexOf('--abi')
  return {
    abi: abiIndex >= 0 ? argv[abiIndex + 1] : undefined,
    portable: argv.includes('--portable'),
  }
}

// npm can contact the registry (for example, for the optionalDependencies that
// `napi pre-publish` adds). Under libfaketime the clock is in 2023, so TLS to the
// registry fails or stalls. Run npm with the real clock.
function realClockEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env, NPM_CONFIG_UPDATE_NOTIFIER: 'false' }
  delete env.LD_PRELOAD
  delete env.FAKETIME
  return env
}

function run(cmd: string, args: string[], opts: ExecFileSyncOptions = {}): string {
  const isNpm = cmd === 'npm'
  return execFileSync(cmd, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'inherit'],
    shell: process.platform === 'win32',
    // Fail instead of hanging until the CI job times out.
    timeout: 10 * 60 * 1000,
    ...opts,
    env: { ...(isNpm ? realClockEnv() : process.env), ...opts.env },
  }) as string
}

function readJson<T>(path: string): T {
  return JSON.parse(readFileSync(path, 'utf8')) as T
}

function fail(message: string): never {
  console.error(`pack-smoke: FAIL: ${message}`)
  process.exit(1)
}

function step(message: string): void {
  console.log(`pack-smoke: ${message}`)
}

function pickAbi(requested: string | undefined): string {
  if (requested) return requested
  const binaries = readdirSync(PACKAGE_ROOT).filter((f) => f.startsWith(BINARY_PREFIX) && f.endsWith('.node'))
  if (binaries.length !== 1) {
    fail(`expected exactly one built binary in ${PACKAGE_ROOT}, found [${binaries.join(', ')}]. Pass --abi.`)
  }
  return binaries[0]!.slice(BINARY_PREFIX.length, -'.node'.length)
}

function pack(dir: string, dest: string): PackResult {
  const out = run('npm', ['pack', '--json', '--pack-destination', dest], { cwd: dir })
  const results = JSON.parse(out) as PackResult[]
  if (results.length !== 1) fail(`npm pack in ${dir} returned ${results.length} results`)
  return results[0]!
}

function main(): void {
  const { abi: requestedAbi, portable } = parseArgs(process.argv.slice(2))
  const abi = pickAbi(requestedAbi)
  const binaryName = `${BINARY_PREFIX}${abi}.node`
  const mainManifest = readJson<{ name: string; version: string }>(join(PACKAGE_ROOT, 'package.json'))
  const npmDir = join(PACKAGE_ROOT, 'npm', abi)
  if (!existsSync(npmDir)) {
    fail(`no npm/${abi} package for the built binary ${binaryName}. The napi targets and npm dirs are out of step.`)
  }

  const work = mkdtempSync(join(tmpdir(), 'attestation-pack-smoke-'))
  step(`working in ${work}`)
  try {
    // Platform package: mirror what `napi artifacts` + `napi version` produce.
    const platformDir = join(work, 'platform')
    cpSync(npmDir, platformDir, { recursive: true })
    const platformBinary = join(platformDir, binaryName)
    if (!existsSync(platformBinary)) {
      const built = join(PACKAGE_ROOT, binaryName)
      if (!existsSync(built)) fail(`${binaryName} was not found in npm/${abi} or the package root. Build first.`)
      cpSync(built, platformBinary)
    }
    const platformManifestPath = join(platformDir, 'package.json')
    const platformManifest = readJson<Record<string, unknown> & { name: string; main: string }>(platformManifestPath)
    platformManifest.version = mainManifest.version
    writeFileSync(platformManifestPath, `${JSON.stringify(platformManifest, null, 2)}\n`)
    if (platformManifest.main !== binaryName) {
      fail(`npm/${abi}/package.json "main" is ${platformManifest.main}, expected ${binaryName}`)
    }

    const tarballs = join(work, 'tarballs')
    mkdirSync(tarballs)
    const mainPack = pack(PACKAGE_ROOT, tarballs)
    const platformPack = pack(platformDir, tarballs)

    step('checking the main tarball contents')
    const mainFiles = mainPack.files.map((f) => f.path)
    for (const required of MAIN_REQUIRED) {
      if (!mainFiles.includes(required)) fail(`main tarball is missing ${required}. Contents: ${mainFiles.join(', ')}`)
    }
    const forbidden = mainFiles.filter((f) => MAIN_FORBIDDEN.some((re) => re.test(f)))
    if (forbidden.length > 0) fail(`main tarball should not ship: ${forbidden.join(', ')}`)

    step('checking the platform tarball contents')
    const platformFiles = platformPack.files.map((f) => f.path)
    if (!platformFiles.includes(binaryName)) {
      fail(`platform tarball does not contain ${binaryName}. Contents: ${platformFiles.join(', ')}`)
    }

    step('installing both tarballs into an empty consumer project')
    const consumer = join(work, 'consumer')
    cpSync(join(PACKAGE_ROOT, 'scripts', 'consumer-template'), consumer, { recursive: true })
    // --omit=optional: after `napi pre-publish` the main package lists the platform
    // packages as optionalDependencies. Skip them so npm cannot pull an older
    // published binary from the registry instead of the tarball under test.
    run(
      'npm',
      [
        'install',
        '--no-audit',
        '--no-fund',
        '--no-package-lock',
        '--omit=optional',
        join(tarballs, mainPack.filename),
        join(tarballs, platformPack.filename),
      ],
      { cwd: consumer },
    )

    const installedMain = join(consumer, 'node_modules', ...mainManifest.name.split('/'))
    const strayBinaries = readdirSync(installedMain).filter((f) => f.endsWith('.node'))
    if (strayBinaries.length > 0) fail(`installed main package contains binaries: ${strayBinaries.join(', ')}`)

    step('loading the installed package with require() and import')
    run(process.execPath, ['load-check.cjs'], { cwd: consumer, stdio: 'inherit' })
    run(process.execPath, ['load-check.mjs'], { cwd: consumer, stdio: 'inherit' })

    step('type-checking a TypeScript consumer against the published types')
    run(
      process.execPath,
      [join(PACKAGE_ROOT, 'node_modules', 'typescript', 'bin', 'tsc'), '-p', 'tsconfig.json', '--typeRoots', join(PACKAGE_ROOT, 'node_modules', '@types')],
      { cwd: consumer, stdio: 'inherit' },
    )

    step(`running the ${portable ? 'portable' : 'full'} test suite against the installed package`)
    const entry = require.resolve(mainManifest.name, { paths: [consumer] })
    const specs = portable
      ? ['test-dist/__test__/inputs.spec.mjs', 'test-dist/__test__/worker.spec.mjs']
      : []
    run(process.execPath, [join(PACKAGE_ROOT, 'node_modules', 'ava', 'entrypoints', 'cli.js'), ...specs], {
      cwd: PACKAGE_ROOT,
      stdio: 'inherit',
      env: { ...process.env, ATTESTATION_BINDINGS_ENTRY: entry },
    })

    step('OK')
  } finally {
    rmSync(work, { recursive: true, force: true })
  }
}

main()
