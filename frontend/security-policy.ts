// This hash authorizes only Cytoscape 3.34.4's fixed container stylesheet.
export const CYTOSCAPE_STYLE = '.__________cytoscape_container { position: relative; }'
export const CYTOSCAPE_STYLE_HASH = 'sha256-pgvDUBa4IjFA2yuSJ2cqcyxmNYJMborsd0ORcRv9vw8='

// Callers supply the result of the existing parseApiBaseUrl validator.
export function securityHeaders(apiOrigin: string): Record<string, string> {
  return {
    'Content-Security-Policy': [
      "default-src 'none'", "script-src 'self'", "script-src-attr 'none'",
      `style-src 'self' '${CYTOSCAPE_STYLE_HASH}'`, "style-src-attr 'none'",
      `connect-src ${apiOrigin}`, "img-src 'none'", "font-src 'none'",
      "object-src 'none'", "base-uri 'none'", "frame-ancestors 'none'",
      "form-action 'none'", "worker-src 'none'", "frame-src 'none'",
    ].join('; '),
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  }
}

export type SecurityManifest = {
  version: 1
  apiOrigin: string
  headers: Record<string, string>
  files: Record<string, string>
  buildId: string
}

export function cacheControl(path: string, files: Record<string, string>): string {
  return Object.hasOwn(files, path) && /^assets\/.+-[A-Za-z0-9_-]{8,}\.(js|css)$/.test(path)
    ? 'public, max-age=31536000, immutable'
    : 'no-cache'
}
