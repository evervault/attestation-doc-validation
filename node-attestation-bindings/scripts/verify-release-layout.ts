// Checks the npm/ layout that `npm publish` would ship, after `napi artifacts`
// and `napi pre-publish --skip-optional-publish` have run. The publish workflow
// runs this on every pull request (as a release rehearsal) and before a real
// publish.
//
// Usage: node test-dist/scripts/verify-release-layout.js
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'

import { PACKAGE_ROOT } from '../__test__/helpers'

interface Manifest {
  name: string
  version: string
  license?: string
  main?: string
  files?: string[]
  os?: string[]
  cpu?: string[]
  optionalDependencies?: Record<string, string>
  napi?: { targets?: string[] }
}

const errors: string[] = []
const readManifest = (dir: string): Manifest => JSON.parse(readFileSync(join(dir, 'package.json'), 'utf8')) as Manifest

const main = readManifest(PACKAGE_ROOT)
const npmRoot = join(PACKAGE_ROOT, 'npm')
const platformDirs = readdirSync(npmRoot, { withFileTypes: true })
  .filter((d) => d.isDirectory())
  .map((d) => d.name)
  .sort()

const expectedTargets = main.napi?.targets?.length
if (expectedTargets !== undefined && expectedTargets !== platformDirs.length) {
  errors.push(`package.json lists ${expectedTargets} napi targets, but npm/ has ${platformDirs.length} platform packages`)
}

if (!existsSync(join(PACKAGE_ROOT, 'LICENSE'))) {
  errors.push('the main package has no LICENSE file')
}

const platformNames = new Set<string>()
for (const dir of platformDirs) {
  const path = join(npmRoot, dir)
  const pkg = readManifest(path)
  const where = `npm/${dir}`
  platformNames.add(pkg.name)

  if (pkg.name !== `${main.name}-${dir}`) errors.push(`${where}: name is ${pkg.name}, expected ${main.name}-${dir}`)
  if (pkg.version !== main.version) errors.push(`${where}: version is ${pkg.version}, expected ${main.version}`)
  if (pkg.license !== main.license) errors.push(`${where}: license is ${pkg.license}, expected ${main.license}`)
  if (!pkg.os?.length) errors.push(`${where}: "os" must be set, or npm installs it everywhere`)
  // A universal binary runs on every CPU of its OS, so only it may omit "cpu".
  if (!pkg.cpu?.length && !dir.endsWith('-universal')) errors.push(`${where}: "cpu" must be set`)
  if (!existsSync(join(path, 'LICENSE'))) errors.push(`${where}: no LICENSE file`)

  if (!pkg.main) {
    errors.push(`${where}: no "main" field`)
  } else {
    if (!existsSync(join(path, pkg.main))) errors.push(`${where}: the binary ${pkg.main} is missing`)
    if (!pkg.files?.includes(pkg.main)) errors.push(`${where}: "files" does not include ${pkg.main}, so npm will not ship it`)
  }
}

const optional = main.optionalDependencies ?? {}
for (const name of platformNames) {
  if (optional[name] !== main.version) {
    errors.push(`optionalDependencies["${name}"] is ${optional[name] ?? 'missing'}, expected ${main.version}`)
  }
}
for (const name of Object.keys(optional)) {
  if (!platformNames.has(name)) errors.push(`optionalDependencies lists ${name}, which has no npm/ package`)
}

if (errors.length > 0) {
  console.error(`verify-release-layout: ${errors.length} problem(s):\n${errors.map((e) => `  - ${e}`).join('\n')}`)
  process.exit(1)
}
console.log(`verify-release-layout: OK (${platformDirs.length} platform packages at ${main.version})`)
