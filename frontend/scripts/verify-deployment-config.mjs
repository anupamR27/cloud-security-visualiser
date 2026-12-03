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

// Read-only validation: never repair a mismatched policy or regenerate config.
export function verifyDeploymentConfig(config, apiBaseUrl, mode, directory = resolve(root, 'dist')) {
  assert.ok(['--preflight', '--postbuild'].includes(mode), 'Expected --preflight or --postbuild')
  const origin = parseApiBaseUrl(apiBaseUrl, true)
  assert.match(origin, /^https:\/\/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.onrender\.com$/, 'Set the confirmed Render HTTPS origin; placeholders are not deployable')
  assert.deepEqual(config, {
    $schema: 'https://openapi.vercel.sh/vercel.json',
    framework: 'vite', installCommand: 'npm ci --no-audit --no-fund',
    buildCommand: deploymentBuildCommand, outputDirectory: 'dist',
    git: { deploymentEnabled: false }, routes: deploymentRoutes(origin),
  }, 'Vercel commands, origins, headers, routes or deployment controls differ from the approved policy')
  if (mode === '--preflight') return origin

  const manifest = JSON.parse(readFileSync(resolve(directory, 'security-headers.json'), 'utf8'))
  assert.deepEqual(Object.keys(manifest).sort(), ['apiOrigin', 'buildId', 'files', 'headers', 'version'])
  assert.equal(manifest.version, 1)
  assert.equal(manifest.apiOrigin, origin, 'Built API origin differs from deployment origin')
  assert.deepEqual(manifest.headers, securityHeaders(origin), 'Built headers differ from deployment headers')
  assert.ok(manifest.files && typeof manifest.files === 'object' && !Array.isArray(manifest.files))
  assert.ok(Object.hasOwn(manifest.files, 'index.html'))
  assert.ok(Object.keys(manifest.files).some(name => name.endsWith('.js')))
  for (const [name, hash] of Object.entries(manifest.files)) {
    assert.match(name, /^(?:index\.html|assets\/[A-Za-z0-9_-]+-[A-Za-z0-9_-]{8,}\.(?:js|css))$/)
    assert.match(hash, /^[a-f0-9]{64}$/)
    const path = resolve(directory, name)
    assert.ok(lstatSync(path).isFile(), 'Build output must contain ordinary files')
    assert.equal(digest(readFileSync(path)), hash, `Changed asset: ${name}`)
  }
  const actual = readdirSync(directory, { recursive: true }).filter(name => {
    const info = lstatSync(resolve(directory, name))
    assert.ok(!info.isSymbolicLink(), 'Symlinks are not permitted in deployment output')
    return info.isFile()
  }).sort()
  assert.deepEqual(actual, [...Object.keys(manifest.files), 'security-headers.json'].sort(), 'Unmanifested build files')
  assert.equal(manifest.buildId, digest(JSON.stringify([origin, Object.entries(manifest.files).sort()])))
  const scripts = Object.keys(manifest.files).filter(name => name.endsWith('.js'))
  assert.ok(scripts.some(name => readFileSync(resolve(directory, name), 'utf8').includes(JSON.stringify(origin))), 'Runtime bundle does not contain the approved origin')
  return origin
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    assert.equal(process.versions.node.split('.')[0], '24', 'Select Node 24.x for deployment')
    assert.equal(process.argv.length, 3, 'Supply exactly one verification mode')
    const config = JSON.parse(readFileSync(resolve(root, 'vercel.json'), 'utf8'))
    const origin = verifyDeploymentConfig(config, process.env.VITE_API_BASE_URL, process.argv[2])
    console.log(`Deployment configuration verified (${process.argv[2]}): ${origin}; Node ${process.versions.node}`)
  } catch {
    console.error('Deployment blocked: confirm the Render origin and ensure vercel.json, build output and security policy match. See README Phase 8.')
    process.exitCode = 1
  }
}
