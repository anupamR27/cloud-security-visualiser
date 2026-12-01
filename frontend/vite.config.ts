import { defineConfig, loadEnv, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
// Node built-ins are available to Vite; no additional @types/node dependency is needed.
// @ts-expect-error This project does not install Node type declarations.
import { createHash } from 'node:crypto'
// @ts-expect-error This project does not install Node type declarations.
import { readFileSync } from 'node:fs'
// @ts-expect-error This project does not install Node type declarations.
import { resolve } from 'node:path'
import { parseApiBaseUrl } from './src/api'
import { cacheControl, securityHeaders, type SecurityManifest } from './security-policy'

function digest(value: string | Uint8Array): string {
  return createHash('sha256').update(value).digest('hex')
}

function buildId(apiOrigin: string, files: Record<string, string>): string {
  return digest(JSON.stringify([apiOrigin, Object.entries(files).sort()]))
}

function readManifest(directory: string): SecurityManifest {
  try {
    const manifest = JSON.parse(readFileSync(resolve(directory, 'security-headers.json'), 'utf8'))
    if (!manifest || Object.keys(manifest).sort().join(',') !== 'apiOrigin,buildId,files,headers,version' ||
        manifest.version !== 1 || typeof manifest.apiOrigin !== 'string' ||
        parseApiBaseUrl(manifest.apiOrigin, true) !== manifest.apiOrigin) throw new Error()
    const expected = securityHeaders(manifest.apiOrigin)
    if (!manifest.headers || Object.keys(manifest.headers).length !== Object.keys(expected).length ||
        !Object.entries(expected).every(([name, value]) => manifest.headers[name] === value)) throw new Error()
    if (!manifest.files || typeof manifest.files !== 'object' || Array.isArray(manifest.files) ||
        !Object.hasOwn(manifest.files, 'index.html')) throw new Error()
    for (const [name, hash] of Object.entries(manifest.files)) {
      if (!(name === 'index.html' || /^assets\/[A-Za-z0-9_-]+\.(js|css)$/.test(name)) ||
          typeof hash !== 'string' || !/^[a-f0-9]{64}$/.test(hash) ||
          digest(readFileSync(resolve(directory, name))) !== hash) throw new Error()
    }
    if (!Object.keys(manifest.files).some(name => name.endsWith('.js')) ||
        manifest.buildId !== buildId(manifest.apiOrigin, manifest.files)) throw new Error()
    return manifest
  } catch {
    throw new Error('Missing, invalid, or inconsistent dist/security-headers.json. Rebuild with a valid VITE_API_BASE_URL before previewing.')
  }
}

export default defineConfig(({ command, mode, isPreview }) => {
  // Preview must use its built artifact, even if the current environment changed.
  const env = isPreview ? {} : loadEnv(mode, '.', 'VITE_')
  const apiOrigin = isPreview ? '' : parseApiBaseUrl(env.VITE_API_BASE_URL, command === 'build')
  const policy: Plugin = {
    name: 'frontend-security-policy',
    enforce: 'post',
    generateBundle: {
      order: 'post',
      handler(_, bundle) {
        const files: Record<string, string> = {}
        for (const [name, output] of Object.entries(bundle)) {
          files[name] = digest(output.type === 'chunk' ? output.code : output.source)
        }
        const manifest: SecurityManifest = {
          version: 1, apiOrigin, headers: securityHeaders(apiOrigin), files,
          buildId: buildId(apiOrigin, files),
        }
        this.emitFile({ type: 'asset', fileName: 'security-headers.json', source: JSON.stringify(manifest, null, 2) + '\n' })
      },
    },
    configurePreviewServer(server) {
      const manifest = readManifest(resolve(server.config.root, server.config.build.outDir))
      server.middlewares.use((req, res, next) => {
        let path = ''
        try { path = decodeURIComponent(new URL((req as { url?: string }).url ?? '/', 'http://localhost').pathname).slice(1) } catch { /* revalidate invalid paths */ }
        const original = res.writeHead
        // Apply at response-start, after Vite's static server and SPA fallback.
        res.writeHead = function (...args: Parameters<typeof original>) {
          const headers = { ...manifest.headers, 'Cache-Control': cacheControl(path, manifest.files) }
          const index = typeof args[1] === 'string' ? 2 : 1
          const supplied = args[index]
          // writeHead's explicit headers override setHeader, including sirv's cache policy.
          if (supplied && typeof supplied === 'object') {
            const entries: [string, unknown][] = Array.isArray(supplied)
              ? supplied.reduce((pairs: [string, unknown][], name: string, i: number) => {
                  if (i % 2 === 0) pairs.push([name, supplied[i + 1]])
                  return pairs
                }, [])
              : Object.entries(supplied)
            const controlled = Object.keys(headers).map(name => name.toLowerCase())
            args[index] = Object.fromEntries(entries.filter(([name]) => !controlled.includes(name.toLowerCase())))
          }
          for (const [name, value] of Object.entries(headers)) res.setHeader(name, value)
          return original.apply(this, args)
        }
        next()
      })
    },
  }
  return {
    plugins: [react(), policy],
    ...(command === 'build' ? { define: { 'import.meta.env.VITE_API_BASE_URL': JSON.stringify(apiOrigin) } } : {}),
    server: {
      proxy: {
        '/api': 'http://127.0.0.1:8000',
      },
    },
  }
})
