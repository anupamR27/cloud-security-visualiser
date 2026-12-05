import { after, before, describe, test, mock } from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, readFile, writeFile, rm, mkdir, cp, realpath } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { IncomingMessage, Server, ServerResponse } from 'node:http'
import { Duplex } from 'node:stream'
import { once } from 'node:events'
import { spawnSync } from 'node:child_process'
import { build, loadConfigFromFile, preview } from 'vite'
import { CYTOSCAPE_STYLE, CYTOSCAPE_STYLE_HASH, cacheControl, securityHeaders } from '../security-policy.ts'
import { parseApiBaseUrl } from '../src/api.ts'
import { deploymentRoutes, verifyDeploymentConfig } from '../scripts/verify-deployment-config.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const configFile = resolve(root, 'vite.config.ts')
const originA = 'https://backend.example.test'
const originB = 'https://second.example.test:8443'
const originalEnv = process.env.VITE_API_BASE_URL
let temp, directory, manifestA, manifestB, bundleA
const hash = value => createHash('sha256').update(value).digest('hex')

async function config(command = 'serve', isPreview = true) {
  return (await loadConfigFromFile({ command, mode: 'production', isPreview }, configFile, root, 'silent')).config
}
async function readManifest() {
  return JSON.parse(await readFile(resolve(directory, 'security-headers.json'), 'utf8'))
}
async function checkPreviewManifest() {
  const loaded = await config()
  const plugin = loaded.plugins.find(p => p.name === 'frontend-security-policy')
  plugin.configurePreviewServer({ config: { root, build: { outDir: directory } }, middlewares: { use() {} } })
}
async function alteredManifest(change, callback) {
  const current = await readFile(resolve(directory, 'security-headers.json'), 'utf8')
  try {
    await writeFile(resolve(directory, 'security-headers.json'), change(JSON.parse(current)))
    await callback()
  } finally {
    await writeFile(resolve(directory, 'security-headers.json'), current)
  }
}

before(async () => {
  temp = await mkdtemp(resolve(tmpdir(), 'cloud-security-csp-'))
  directory = resolve(temp, 'dist')
  process.env.VITE_API_BASE_URL = 'https://BACKEND.example.test:443///'
  await build({ root, configFile, logLevel: 'silent', build: { outDir: directory, emptyOutDir: true } })
  manifestA = await readManifest()
  bundleA = await readFile(resolve(directory, Object.keys(manifestA.files).find(name => name.endsWith('.js'))), 'utf8')
})
after(async () => {
  if (originalEnv === undefined) delete process.env.VITE_API_BASE_URL
  else process.env.VITE_API_BASE_URL = originalEnv
  if (temp) await rm(temp, { recursive: true, force: true })
})

test('exact complete CSP and five security headers', () => {
  assert.deepEqual(securityHeaders(originA), {
    'Content-Security-Policy': "default-src 'none'; script-src 'self'; script-src-attr 'none'; style-src 'self' 'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='; style-src-attr 'none'; connect-src https://backend.example.test; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; worker-src 'none'; frame-src 'none'",
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer', 'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  })
})
test('no permissive sources or unapproved policies', () => {
  const headers = securityHeaders(originA)
  assert.doesNotMatch(headers['Content-Security-Policy'], /unsafe-inline|unsafe-eval|\*|blob:|data:|https:(?:\s|;)|wss?:/)
  for (const key of ['Strict-Transport-Security', 'Cross-Origin-Opener-Policy', 'Cross-Origin-Embedder-Policy', 'Cross-Origin-Resource-Policy']) assert.equal(headers[key], undefined)
})
test('independent Cytoscape source extraction matches approved text including whitespace', async () => {
  const source = await readFile(resolve(root, 'node_modules/cytoscape/src/extensions/renderer/base/index.mjs'), 'utf8')
  const className = source.match(/var className\s*=\s*'([^']+)'/)[1]
  const expression = source.match(/stylesheet\.textContent = '\.'\+className\+'([^']+)'/)[1]
  const actual = '.' + className + expression
  assert.equal(actual, CYTOSCAPE_STYLE)
  assert.equal('sha256-' + createHash('sha256').update(actual).digest('base64'), CYTOSCAPE_STYLE_HASH)
  assert.notEqual('sha256-' + createHash('sha256').update(actual + '\n').digest('base64'), CYTOSCAPE_STYLE_HASH)
})
test('production bundle retains fixed style injection without dynamic execution', () => {
  assert.match(bundleA, /__________cytoscape_container/)
  assert.match(bundleA, /\.textContent="\."\+[A-Za-z_$][\w$]*\+" \{ position: relative; \}"/)
  assert.doesNotMatch(bundleA, /\beval\(|new Function\(|new Worker\(/)
})
test('production HTML has only external scripts and stylesheet', async () => {
  const html = await readFile(resolve(directory, 'index.html'), 'utf8')
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)]
  assert.ok(scripts.length > 0)
  for (const [, attributes, body] of scripts) { assert.match(attributes, /src="\/assets\//); assert.equal(body.trim(), '') }
  assert.doesNotMatch(html, /<style\b|\sstyle=|\son[a-z]+=/i)
  assert.match(html, /rel="stylesheet"[^>]*href="\/assets\//)
})
test('build manifest uses the runtime normalized origin and verifies every asset', async () => {
  assert.equal(manifestA.apiOrigin, parseApiBaseUrl('https://BACKEND.example.test:443///', true))
  assert.deepEqual(manifestA.headers, securityHeaders(originA))
  assert.ok(bundleA.includes(JSON.stringify(originA)))
  assert.ok(!bundleA.includes('https://BACKEND.example.test:443///'))
  for (const [name, digest] of Object.entries(manifestA.files)) assert.equal(hash(await readFile(resolve(directory, name))), digest)
  assert.equal(manifestA.buildId, hash(JSON.stringify([originA, Object.entries(manifestA.files).sort()])))
  await checkPreviewManifest()
})
test('preview ignores a changed or invalid current environment', async () => {
  process.env.VITE_API_BASE_URL = 'http://invalid.example.test/api'
  await checkPreviewManifest()
  assert.equal((await readManifest()).apiOrigin, originA)
})
test('malformed and missing manifests fail clearly', async () => {
  await alteredManifest(() => '{broken', () => assert.rejects(checkPreviewManifest, /Missing, invalid, or inconsistent/))
  const current = await readFile(resolve(directory, 'security-headers.json'))
  try {
    await rm(resolve(directory, 'security-headers.json'))
    await assert.rejects(checkPreviewManifest, /Missing, invalid, or inconsistent/)
  } finally { await writeFile(resolve(directory, 'security-headers.json'), current) }
})
test('weakened or unexpected manifest policy values are rejected', async () => {
  for (const alter of [
    m => { m.headers['Content-Security-Policy'] += "; script-src * 'unsafe-inline'" },
    m => { m.headers['X-Frame-Options'] = 'SAMEORIGIN' },
    m => { delete m.headers['Permissions-Policy'] },
    m => { m.headers['Cross-Origin-Embedder-Policy'] = 'require-corp' },
    m => { m.extra = true }, m => { m.version = 2 },
    m => { m.apiOrigin = 'https://backend.example.test/' },
    m => { m.apiOrigin = originB; m.headers = securityHeaders(originB) },
    m => { m.files['../outside.js'] = 'a'.repeat(64) },
  ]) {
    await alteredManifest(m => { alter(m); return JSON.stringify(m) }, () => assert.rejects(checkPreviewManifest, /Missing, invalid, or inconsistent/))
  }
})
test('modified built assets cannot silently use an old manifest', async () => {
  const path = resolve(directory, 'index.html'), original = await readFile(path)
  try { await writeFile(path, 'changed'); await assert.rejects(checkPreviewManifest, /inconsistent/) }
  finally { await writeFile(path, original) }
})
test('all previously invalid production base configurations remain rejected', async () => {
  for (const value of [undefined, '', 'http://backend.example.test', 'https://user:password@backend.example.test', 'https://backend.example.test/api', 'https://backend.example.test/path', 'https://backend.example.test?x=1', 'https://backend.example.test#x', 'https://bad_.test']) {
    if (value === undefined) delete process.env.VITE_API_BASE_URL
    else process.env.VITE_API_BASE_URL = value
    await assert.rejects(() => config('build', false), /VITE_API_BASE_URL/)
  }
})
test('ordinary development has no CSP middleware or production define and retains API proxy', async () => {
  delete process.env.VITE_API_BASE_URL
  const loaded = await config('serve', false)
  assert.equal(loaded.server.proxy['/api'], 'http://127.0.0.1:8000')
  assert.equal(loaded.server.headers, undefined)
  assert.equal(loaded.define, undefined)
  assert.ok(loaded.plugins.flat().some(p => p?.name?.includes('react')))
  assert.ok(!loaded.plugins.some(p => p.configureServer))
})
test('cache policies distinguish known hashed assets and unversioned/fallback paths', () => {
  const file = Object.keys(manifestA.files).find(name => name.endsWith('.js'))
  assert.equal(cacheControl(file, manifestA.files), 'public, max-age=31536000, immutable')
  for (const path of ['index.html', '', 'nested/route', 'security-headers.json', 'assets/missing-12345678.js']) assert.equal(cacheControl(path, manifestA.files), 'no-cache')
})

async function requestInMemory(server, url) {
  const chunks = []
  const socket = new Duplex({ read() {}, write(chunk, encoding, done) { chunks.push(Buffer.from(chunk)); done() } })
  const req = new IncomingMessage(socket)
  Object.assign(req, { method: 'GET', url, headers: { host: 'localhost', accept: '*/*' }, httpVersion: '1.1', httpVersionMajor: 1, httpVersionMinor: 1 })
  const res = new ServerResponse(req)
  res.assignSocket(socket)
  // Node's HTTP connection normally forwards socket drainage to its response.
  socket.on('drain', () => res.emit('drain'))
  const finished = once(res, 'finish')
  req.push(null)
  server.middlewares(req, res)
  await finished
  socket.destroy()
  return { status: res.statusCode, headers: res.getHeaders(), raw: Buffer.concat(chunks).toString() }
}

test('actual Vite preview stack delivers headers on HTML, SPA fallback, assets and metadata', { timeout: 10000 }, async () => {
  // Only the TCP listener is substituted; use real Vite middleware and HTTP response objects.
  const listener = mock.method(Server.prototype, 'listen', function (...args) { queueMicrotask(args.at(-1)); return this })
  const address = mock.method(Server.prototype, 'address', () => ({ address: '127.0.0.1', family: 'IPv4', port: 4173 }))
  let server
  try {
    process.env.VITE_API_BASE_URL = originB
    server = await preview({ root, configFile, logLevel: 'silent', build: { outDir: directory }, preview: { host: '127.0.0.1', open: false } })
    const asset = Object.keys(manifestA.files).find(name => name.endsWith('.js'))
    for (const path of ['/', '/index.html', '/nested/fallback', '/' + asset, '/security-headers.json']) {
      const response = await requestInMemory(server, path)
      assert.equal(response.status, 200, path)
      for (const [name, value] of Object.entries(manifestA.headers)) {
        assert.equal(response.headers[name.toLowerCase()], value, path)
        assert.equal(response.raw.split('\r\n\r\n')[0].toLowerCase().split(name.toLowerCase() + ':').length - 1, 1)
      }
      assert.equal(response.headers['cache-control'], path === '/' + asset ? 'public, max-age=31536000, immutable' : 'no-cache', path)
      if (path === '/nested/fallback') assert.match(response.raw, /<div id="root">/)
    }
  } finally { if (server) await server.close(); listener.mock.restore(); address.mock.restore() }
})
test('rebuilding with a second valid origin replaces policy and runtime together', async () => {
  process.env.VITE_API_BASE_URL = originB + '/'
  await build({ root, configFile, logLevel: 'silent', build: { outDir: directory, emptyOutDir: true } })
  manifestB = await readManifest()
  assert.equal(manifestB.apiOrigin, originB)
  assert.deepEqual(manifestB.headers, securityHeaders(originB))
  assert.notEqual(manifestB.buildId, manifestA.buildId)
  const js = await readFile(resolve(directory, Object.keys(manifestB.files).find(name => name.endsWith('.js'))), 'utf8')
  assert.ok(js.includes(JSON.stringify(originB)))
  assert.ok(!js.includes(JSON.stringify(originA)))
  await checkPreviewManifest()
  await alteredManifest(() => JSON.stringify(manifestA), () => assert.rejects(checkPreviewManifest, /inconsistent/))
})

describe('deployment configuration', () => {
  // Confirmed production origin; builds and verification remain local.
  const deploymentOrigin = 'https://cloud-security-visualiser.onrender.com'
  let deploymentConfig, deploymentDirectory, deploymentManifest
  before(async () => {
    deploymentConfig = JSON.parse(await readFile(resolve(root, 'vercel.json'), 'utf8'))
    deploymentDirectory = resolve(temp, 'deployment')
    const saved = process.env.VITE_API_BASE_URL
    try {
      process.env.VITE_API_BASE_URL = deploymentOrigin
      await build({ root, configFile, logLevel: 'silent', build: { outDir: deploymentDirectory, emptyOutDir: true } })
      deploymentManifest = JSON.parse(await readFile(resolve(deploymentDirectory, 'security-headers.json'), 'utf8'))
    } finally {
      if (saved === undefined) delete process.env.VITE_API_BASE_URL
      else process.env.VITE_API_BASE_URL = saved
    }
  })

  test('deployment config requires both gates and the confirmed production origin', async () => {
    const current = JSON.parse(await readFile(resolve(root, 'vercel.json'), 'utf8'))
    assert.equal(current.buildCommand, 'node scripts/verify-deployment-config.mjs --preflight && npm run build && node scripts/verify-deployment-config.mjs --postbuild')
    assert.deepEqual(current.git, { deploymentEnabled: false })
    assert.deepEqual(current.routes, deploymentRoutes(deploymentOrigin))
    assert.equal(verifyDeploymentConfig(current, deploymentOrigin, '--preflight'), deploymentOrigin)
    const result = spawnSync(process.execPath, [resolve(root, 'scripts/verify-deployment-config.mjs'), '--preflight'], {
      encoding: 'utf8', env: { ...process.env, VITE_API_BASE_URL: deploymentOrigin },
    })
    assert.equal(result.status, 0, result.stderr)
    assert.match(result.stdout, /Deployment configuration verified/)
    for (const origin of [undefined, '', originA, 'https://different-service.onrender.com']) {
      assert.throws(() => verifyDeploymentConfig(current, origin, '--preflight'))
      const env = { ...process.env }
      delete env.VITE_API_BASE_URL
      if (origin !== undefined) env.VITE_API_BASE_URL = origin
      const rejected = spawnSync(process.execPath, [resolve(root, 'scripts/verify-deployment-config.mjs'), '--preflight'], { encoding: 'utf8', env })
      assert.equal(rejected.status, 1)
      assert.match(rejected.stderr, /Deployment blocked/)
    }
  })

  test('deployment gates accept matching configuration and a real Vite build', () => {
    assert.equal(verifyDeploymentConfig(deploymentConfig, deploymentOrigin + '/', '--preflight'), deploymentOrigin)
    assert.equal(verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory), deploymentOrigin)
  })

  test('deployment rejects missing, placeholder, insecure and non-provider origins', () => {
    for (const origin of [undefined, '', originA, 'http://cloud-security-visualiser.onrender.com', 'https://evil.example', deploymentOrigin + '/api', deploymentOrigin + '?x=1', 'https://user:secret@cloud-security-visualiser.onrender.com', 'https://onrender.com.evil.test']) {
      assert.throws(() => verifyDeploymentConfig(deploymentConfig, origin, '--preflight'), String(origin))
    }
    assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--skip'))
  })

  test('deployment rejects changes to gates, automatic deployment, headers and routing', () => {
    for (const change of [
      c => { c.buildCommand = 'npm run build' },
      c => { c.installCommand = 'npm install' },
      c => { c.outputDirectory = 'other' },
      c => { c.git.deploymentEnabled = true },
      c => { c.routes[0].headers['Content-Security-Policy'] += "; connect-src *" },
      c => { delete c.routes[0].headers['X-Content-Type-Options'] },
      c => { c.routes[0].headers['X-Frame-Options'] = 'SAMEORIGIN' },
      c => { c.routes[0].headers['X-Frame-Options-Extra'] = 'DENY' },
      c => { c.routes[1].src = '^/.*$' },
      c => { c.routes.splice(2, 1) },
      c => { c.routes[3].status = 200 },
      c => { c.routes[3].headers['Cache-Control'] = 'public, max-age=31536000, immutable' },
      c => { c.routes[4].dest = 'https://evil.example' },
      c => { c.rewrites = [{ source: '/(.*)', destination: '/index.html' }] },
    ]) {
      const altered = structuredClone(deploymentConfig)
      change(altered)
      assert.throws(() => verifyDeploymentConfig(altered, deploymentOrigin, '--preflight'))
    }
  })

  test('deployment rejects malformed, missing or inconsistent manifests', async () => {
    const path = resolve(deploymentDirectory, 'security-headers.json')
    const original = await readFile(path)
    try {
      await rm(path)
      assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory))
      await writeFile(path, '{broken')
      assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory))
      for (const change of [
        m => { m.apiOrigin = originA }, m => { m.version = 2 },
        m => { m.buildId = '0'.repeat(64) }, m => { m.extra = true },
        m => { m.headers['Content-Security-Policy'] += "; script-src *" },
        m => { delete m.headers['Permissions-Policy'] },
        m => { m.files['../outside.js'] = 'a'.repeat(64) },
        m => { delete m.files['index.html'] },
      ]) {
        const altered = structuredClone(deploymentManifest)
        change(altered)
        await writeFile(path, JSON.stringify(altered))
        assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory))
      }
    } finally { await writeFile(path, original) }
  })

  test('deployment rejects missing, changed and unmanifested assets', async () => {
    const asset = Object.keys(deploymentManifest.files).find(name => name.endsWith('.js'))
    const path = resolve(deploymentDirectory, asset), original = await readFile(path)
    const extra = resolve(deploymentDirectory, 'unexpected.txt')
    try {
      await rm(path)
      assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory))
      await writeFile(path, 'changed')
      assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory))
      await writeFile(path, original)
      await writeFile(extra, 'unexpected')
      assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, '--postbuild', deploymentDirectory))
    } finally { await writeFile(path, original); await rm(extra, { force: true }) }
  })

  test('diagnostic codes distinguish origins, key sets and every approved policy leaf', () => {
    const sentinel = 'SENTINEL_PRIVATE_VALUE_9E'
    const expect = (value, origin, code, field = '') => assert.throws(
      () => verifyDeploymentConfig(value, origin, '--preflight'),
      error => {
        assert.equal(error.code, code)
        assert.equal(error.field, field)
        assert.doesNotMatch(error.stack, /SENTINEL_PRIVATE_VALUE_9E/)
        assert.equal(Object.hasOwn(error, 'actual'), false)
        assert.equal(Object.hasOwn(error, 'expected'), false)
        return true
      },
    )
    expect(deploymentConfig, undefined, 'DEPLOY_ORIGIN_MISSING')
    expect(deploymentConfig, '', 'DEPLOY_ORIGIN_EMPTY')
    expect(deploymentConfig, '   ', 'DEPLOY_ORIGIN_EMPTY')
    expect(deploymentConfig, sentinel, 'DEPLOY_ORIGIN_INVALID')
    expect(deploymentConfig, originA, 'DEPLOY_ORIGIN_PROVIDER')
    expect(deploymentConfig, 'https://other.onrender.com', 'DEPLOY_ORIGIN_MISMATCH', 'config.routes[0].headers.Content-Security-Policy')
    const extra = structuredClone(deploymentConfig)
    extra[sentinel] = sentinel
    expect(extra, deploymentOrigin, 'DEPLOY_CONFIG_KEYS', 'config')
    const missing = structuredClone(deploymentConfig)
    delete missing.$schema
    expect(missing, deploymentOrigin, 'DEPLOY_CONFIG_KEYS', 'config')
    const nested = structuredClone(deploymentConfig)
    nested.routes[0].headers[sentinel] = sentinel
    expect(nested, deploymentOrigin, 'DEPLOY_CONFIG_KEYS', 'config.routes[0].headers')
    // Derive mutations from the trusted fixture; no acceptance condition is skipped.
    function visit(value, keys = [], field = 'config') {
      if (value && typeof value === 'object') {
        for (const key of Object.keys(value)) visit(value[key], [...keys, key], Array.isArray(value) ? `${field}[${key}]` : `${field}.${key}`)
      } else {
        const changed = structuredClone(deploymentConfig)
        let parent = changed
        for (const key of keys.slice(0, -1)) parent = parent[key]
        parent[keys.at(-1)] = sentinel
        expect(changed, deploymentOrigin, 'DEPLOY_CONFIG_MISMATCH', field)
      }
    }
    visit(deploymentConfig)
    assert.throws(() => verifyDeploymentConfig(deploymentConfig, deploymentOrigin, sentinel), { code: 'DEPLOY_MODE' })
  })

  test('real CLI reports safe phase-specific diagnostics and nonzero rejection status', async () => {
    await mkdir(resolve(temp, 'diagnostic-cli/scripts'), { recursive: true })
    const fixture = await realpath(resolve(temp, 'diagnostic-cli'))
    await mkdir(resolve(fixture, 'src'), { recursive: true })
    for (const name of ['scripts/verify-deployment-config.mjs', 'src/api.ts', 'security-policy.ts', 'package.json']) {
      await cp(resolve(root, name), resolve(fixture, name))
    }
    await cp(deploymentDirectory, resolve(fixture, 'dist'), { recursive: true })
    const configPath = resolve(fixture, 'vercel.json')
    const manifestPath = resolve(fixture, 'dist/security-headers.json')
    const sentinel = 'SENTINEL_PRIVATE_VALUE_9E'
    const run = (mode, origin = deploymentOrigin, preload = '') => {
      const env = { ...process.env, VITE_API_BASE_URL: origin, UNUSED_SECRET: sentinel }
      if (origin === null) delete env.VITE_API_BASE_URL
      const args = preload ? ['--import', 'data:text/javascript,' + encodeURIComponent(preload)] : []
      return spawnSync(process.execPath, [...args, resolve(fixture, 'scripts/verify-deployment-config.mjs'), ...mode], { encoding: 'utf8', env, cwd: temp })
    }
    const rejected = (result, phase, code, field = '') => {
      assert.equal(result.status, 1)
      assert.equal(result.stderr.trim(), `Deployment blocked (${phase}): ${code}${field ? `: ${field}` : ''}`)
      assert.match(result.stdout, /Node /)
      assert.ok(!(result.stdout + result.stderr).includes(sentinel))
      assert.ok(!(result.stdout + result.stderr).includes(deploymentOrigin))
    }
    rejected(run(['--preflight']), 'preflight', 'DEPLOY_CONFIG_READ')
    await writeFile(configPath, '{' + sentinel)
    rejected(run(['--preflight']), 'preflight', 'DEPLOY_CONFIG_JSON')
    await writeFile(configPath, JSON.stringify(deploymentConfig))
    for (const phase of ['preflight', 'postbuild']) {
      const success = run(['--' + phase])
      assert.equal(success.status, 0, success.stderr)
      assert.match(success.stdout, new RegExp(`Node ${process.versions.node.replaceAll('.', '\\.')}\\b`))
      assert.ok(!success.stdout.includes(deploymentOrigin))
      rejected(run(['--' + phase], null), phase, 'DEPLOY_ORIGIN_MISSING')
      rejected(run(['--' + phase], ''), phase, 'DEPLOY_ORIGIN_EMPTY')
      rejected(run(['--' + phase], sentinel), phase, 'DEPLOY_ORIGIN_INVALID')
      rejected(run(['--' + phase], 'https://other.onrender.com'), phase, 'DEPLOY_ORIGIN_MISMATCH', 'config.routes[0].headers.Content-Security-Policy')
    }
    rejected(run([sentinel]), 'invocation', 'DEPLOY_MODE')
    rejected(run(['--preflight', sentinel]), 'preflight', 'DEPLOY_ARGUMENTS')
    const wrongNode = run(['--preflight'], deploymentOrigin, 'Object.defineProperty(process.versions, "node", { value: "22.0.0" })')
    rejected(wrongNode, 'preflight', 'DEPLOY_NODE_VERSION')
    assert.match(wrongNode.stdout, /Node 22\.0\.0/)
    rejected(run(['--preflight'], deploymentOrigin, `process.env = new Proxy(process.env, { get(target, key) { if (key === 'VITE_API_BASE_URL') throw new Error('${sentinel}'); return target[key] } })`), 'preflight', 'DEPLOY_UNEXPECTED')
    const altered = structuredClone(deploymentConfig)
    altered.routes[0].headers['Content-Security-Policy'] = sentinel
    await writeFile(configPath, JSON.stringify(altered))
    rejected(run(['--preflight']), 'preflight', 'DEPLOY_CONFIG_MISMATCH', 'config.routes[0].headers.Content-Security-Policy')
    await writeFile(configPath, JSON.stringify({ ...deploymentConfig, [sentinel]: sentinel }))
    rejected(run(['--preflight']), 'preflight', 'DEPLOY_CONFIG_KEYS', 'config')
    await writeFile(configPath, JSON.stringify(deploymentConfig))
    const originalManifest = await readFile(manifestPath)
    await rm(manifestPath)
    rejected(run(['--postbuild']), 'postbuild', 'DEPLOY_MANIFEST_READ')
    await writeFile(manifestPath, '{' + sentinel)
    rejected(run(['--postbuild']), 'postbuild', 'DEPLOY_MANIFEST_JSON')
    for (const [change, code] of [
      [m => { m[sentinel] = sentinel }, 'DEPLOY_MANIFEST_KEYS'],
      [m => { m.version = sentinel }, 'DEPLOY_MANIFEST_VERSION'],
      [m => { m.apiOrigin = sentinel }, 'DEPLOY_MANIFEST_ORIGIN'],
      [m => { m.headers['Content-Security-Policy'] = sentinel }, 'DEPLOY_MANIFEST_HEADERS'],
      [m => { m.files = null }, 'DEPLOY_MANIFEST_FILES'],
      [m => { delete m.files['index.html'] }, 'DEPLOY_MANIFEST_INDEX'],
      [m => { m.files = { 'index.html': m.files['index.html'] } }, 'DEPLOY_MANIFEST_SCRIPT'],
      [m => { m.files[sentinel] = 'a'.repeat(64) }, 'DEPLOY_ASSET_NAME'],
      [m => { m.files['index.html'] = sentinel }, 'DEPLOY_ASSET_HASH_FORMAT'],
      [m => { m.files['index.html'] = '0'.repeat(64) }, 'DEPLOY_ASSET_HASH'],
      [m => { m.buildId = sentinel }, 'DEPLOY_BUILD_ID'],
    ]) {
      const manifest = JSON.parse(originalManifest)
      change(manifest)
      await writeFile(manifestPath, JSON.stringify(manifest))
      rejected(run(['--postbuild']), 'postbuild', code)
    }
    await writeFile(manifestPath, originalManifest)
    await writeFile(resolve(fixture, 'dist', sentinel), sentinel)
    rejected(run(['--postbuild']), 'postbuild', 'DEPLOY_OUTPUT_FILES')
    await rm(resolve(fixture, 'dist', sentinel))
    await writeFile(resolve(fixture, 'dist/index.html'), sentinel)
    rejected(run(['--postbuild']), 'postbuild', 'DEPLOY_ASSET_HASH')
    await rm(resolve(fixture, 'dist/index.html'))
    rejected(run(['--postbuild']), 'postbuild', 'DEPLOY_ASSET_STAT')
  })

  test('configured route order serves assets, rejects missing files and limits SPA fallback', () => {
    // Evaluate the documented ordered rules and filesystem stop. This is a local
    // semantic check, not a claim to have exercised Vercel's CDN implementation.
    const asset = Object.keys(deploymentManifest.files).find(name => name.endsWith('.js'))
    const existing = new Set(['/', ...Object.keys(deploymentManifest.files).map(name => '/' + name), '/security-headers.json'])
    for (const [path, expectedStatus, expectedDestination, cache] of [
      ['/', 200, '/', 'no-cache'], ['/index.html', 200, '/index.html', 'no-cache'],
      ['/' + asset, 200, '/' + asset, 'public, max-age=31536000, immutable'],
      ['/security-headers.json', 200, '/security-headers.json', 'no-cache'],
      ['/nested/page', 200, '/index.html', 'no-cache'],
      ['/assets/missing-12345678.js', 404, undefined, 'no-cache'],
      ['/assets/missing.css', 404, undefined, 'no-cache'],
      ['/assets/missing', 404, undefined, 'no-cache'],
      ['/missing.json', 404, undefined, 'no-cache'],
      ['/api/scan', 404, undefined, 'no-cache'],
      ['/assets%2Fmissing.js', 404, undefined, 'no-cache'],
    ]) {
      const headers = {}; let status, destination
      for (const route of deploymentConfig.routes) {
        if (route.handle === 'filesystem') {
          if (existing.has(path)) { status = 200; destination = path; break }
        } else if (new RegExp(route.src).test(path)) {
          Object.assign(headers, route.headers)
          if (!route.continue) { status = route.status ?? 200; destination = route.dest; break }
        }
      }
      assert.equal(status, expectedStatus, path)
      assert.equal(destination, expectedDestination, path)
      assert.deepEqual(headers, { ...securityHeaders(deploymentOrigin), 'Cache-Control': cache }, path)
    }
  })
})
