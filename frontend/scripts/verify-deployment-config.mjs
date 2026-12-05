import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { lstatSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseApiBaseUrl } from '../src/api.ts'
import { securityHeaders } from '../security-policy.ts'

export const deploymentBuildCommand = 'node scripts/verify-deployment-config.mjs --preflight && npm run build && node scripts/verify-deployment-config.mjs --postbuild'
const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const digest = value => createHash('sha256').update(value).digest('hex')

// Fixed route order: headers, hashed-asset caching, existing files, missing-file
// rejection, then SPA fallback. Missing hashed assets must not be immutable HTML.
export function deploymentRoutes(origin) {
  return [
    { src: '^/.*$', headers: { ...securityHeaders(origin), 'Cache-Control': 'no-cache' }, continue: true },
    { src: '^/assets/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\\.(?:js|css)$', headers: { 'Cache-Control': 'public, max-age=31536000, immutable' }, continue: true },
    { handle: 'filesystem' },
    { src: '^/(?:assets(?:/.*)?|api(?:/.*)?|.*\\.[^/]*|.*%.*)$', status: 404, headers: { 'Cache-Control': 'no-cache' } },
    { src: '^/.*$', dest: '/index.html', headers: { 'Cache-Control': 'no-cache' } },
  ]
}

// Only diagnostics created here may be printed; never retain underlying errors.
class DeploymentDiagnostic extends Error {
  constructor(code, field = '') {
    super(`${code}${field ? `: ${field}` : ''}`)
    this.code = code
    this.field = field
  }
}

function checked(code, operation, field = '') {
  try { return operation() } catch { throw new DeploymentDiagnostic(code, field) }
}

function readJson(path, readCode, jsonCode) {
  const text = checked(readCode, () => readFileSync(path, 'utf8'))
  return checked(jsonCode, () => JSON.parse(text))
}

// Diagnose only after the original strict comparison rejects. Paths come solely
// from the approved template, never from unknown keys or supplied values.
function comparePolicy(actual, expected, field = 'config') {
  try { assert.deepEqual(actual, expected); return } catch { /* Diagnose below. */ }
  if (actual && expected && typeof actual === 'object' && typeof expected === 'object'
      && Array.isArray(actual) === Array.isArray(expected)) {
    checked('DEPLOY_CONFIG_KEYS', () => assert.deepEqual(Object.keys(actual).sort(), Object.keys(expected).sort()), field)
    for (const key of Object.keys(expected)) {
      comparePolicy(actual[key], expected[key], Array.isArray(expected) ? `${field}[${key}]` : `${field}.${key}`)
    }
  }
  if (field === 'config.routes[0].headers.Content-Security-Policy' && typeof actual === 'string') {
    const source = actual.match(/(?:^|; )connect-src (https:\/\/[^; ]+)(?:;|$)/)?.[1]
    if (source && !expected.includes(`connect-src ${source};`)) {
      throw new DeploymentDiagnostic('DEPLOY_ORIGIN_MISMATCH', field)
    }
  }
  throw new DeploymentDiagnostic('DEPLOY_CONFIG_MISMATCH', field)
}

// Read-only validation: never repair a mismatched policy or regenerate config.
export function verifyDeploymentConfig(config, apiBaseUrl, mode, directory = resolve(root, 'dist')) {
  checked('DEPLOY_MODE', () => assert.ok(['--preflight', '--postbuild'].includes(mode)))
  if (apiBaseUrl === undefined) throw new DeploymentDiagnostic('DEPLOY_ORIGIN_MISSING')
  if (typeof apiBaseUrl === 'string' && !apiBaseUrl.trim()) throw new DeploymentDiagnostic('DEPLOY_ORIGIN_EMPTY')
  const origin = checked('DEPLOY_ORIGIN_INVALID', () => parseApiBaseUrl(apiBaseUrl, true))
  checked('DEPLOY_ORIGIN_PROVIDER', () => assert.match(origin, /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.onrender\.com$/))
  comparePolicy(config, {
    $schema: 'https://openapi.vercel.sh/vercel.json',
    framework: 'vite', installCommand: 'npm ci --no-audit --no-fund',
    buildCommand: deploymentBuildCommand, outputDirectory: 'dist',
    git: { deploymentEnabled: false }, routes: deploymentRoutes(origin),
  })
  if (mode === '--preflight') return origin

  const manifest = readJson(resolve(directory, 'security-headers.json'), 'DEPLOY_MANIFEST_READ', 'DEPLOY_MANIFEST_JSON')
  checked('DEPLOY_MANIFEST_KEYS', () => assert.deepEqual(Object.keys(manifest).sort(), ['apiOrigin', 'buildId', 'files', 'headers', 'version']))
  checked('DEPLOY_MANIFEST_VERSION', () => assert.equal(manifest.version, 1))
  checked('DEPLOY_MANIFEST_ORIGIN', () => assert.equal(manifest.apiOrigin, origin))
  checked('DEPLOY_MANIFEST_HEADERS', () => assert.deepEqual(manifest.headers, securityHeaders(origin)))
  checked('DEPLOY_MANIFEST_FILES', () => assert.ok(manifest.files && typeof manifest.files === 'object' && !Array.isArray(manifest.files)))
  checked('DEPLOY_MANIFEST_INDEX', () => assert.ok(Object.hasOwn(manifest.files, 'index.html')))
  checked('DEPLOY_MANIFEST_SCRIPT', () => assert.ok(Object.keys(manifest.files).some(name => name.endsWith('.js'))))
  for (const [name, hash] of Object.entries(manifest.files)) {
    checked('DEPLOY_ASSET_NAME', () => assert.match(name, /^(?:index\.html|assets\/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\.(?:js|css))$/))
    checked('DEPLOY_ASSET_HASH_FORMAT', () => assert.match(hash, /^[a-f0-9]{64}$/))
    const path = resolve(directory, name)
    const info = checked('DEPLOY_ASSET_STAT', () => lstatSync(path))
    checked('DEPLOY_ASSET_TYPE', () => assert.ok(info.isFile()))
    const content = checked('DEPLOY_ASSET_READ', () => readFileSync(path))
    checked('DEPLOY_ASSET_HASH', () => assert.equal(digest(content), hash))
  }
  const entries = checked('DEPLOY_OUTPUT_READ', () => readdirSync(directory, { recursive: true }))
  const actual = entries.filter(name => {
    const info = checked('DEPLOY_OUTPUT_STAT', () => lstatSync(resolve(directory, name)))
    checked('DEPLOY_OUTPUT_SYMLINK', () => assert.ok(!info.isSymbolicLink()))
    return info.isFile()
  }).sort()
  checked('DEPLOY_OUTPUT_FILES', () => assert.deepEqual(actual, [...Object.keys(manifest.files), 'security-headers.json'].sort()))
  checked('DEPLOY_BUILD_ID', () => assert.equal(manifest.buildId, digest(JSON.stringify([origin, Object.entries(manifest.files).sort()]))))
  const scripts = Object.keys(manifest.files).filter(name => name.endsWith('.js'))
  const containsOrigin = scripts.some(name => checked('DEPLOY_BUNDLE_READ', () => readFileSync(resolve(directory, name), 'utf8')).includes(JSON.stringify(origin)))
  checked('DEPLOY_BUNDLE_ORIGIN', () => assert.ok(containsOrigin))
  return origin
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const phase = process.argv[2] === '--preflight' ? 'preflight' : process.argv[2] === '--postbuild' ? 'postbuild' : 'invocation'
  console.log(`Deployment verification (${phase}); Node ${process.versions.node}`)
  try {
    checked('DEPLOY_NODE_VERSION', () => assert.equal(process.versions.node.split('.')[0], '24'))
    checked('DEPLOY_ARGUMENTS', () => assert.equal(process.argv.length, 3))
    const config = readJson(resolve(root, 'vercel.json'), 'DEPLOY_CONFIG_READ', 'DEPLOY_CONFIG_JSON')
    verifyDeploymentConfig(config, process.env.VITE_API_BASE_URL, process.argv[2])
    console.log(`Deployment configuration verified (${phase})`)
  } catch (error) {
    const diagnostic = error instanceof DeploymentDiagnostic ? error.message : 'DEPLOY_UNEXPECTED'
    console.error(`Deployment blocked (${phase}): ${diagnostic}`)
    process.exitCode = 1
  }
}
