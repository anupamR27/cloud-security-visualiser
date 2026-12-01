export class ApiError extends Error {}

const UNEXPECTED_RESPONSE = 'The backend returned an unexpected response. Please try again.'
export const BACKEND_WAIT_MESSAGE =
  'Waiting for the backend. After inactivity, the free service may need about a minute to wake up.'

// Kept free of browser initialization so Vite can reuse this at build time.
export function parseApiBaseUrl(raw: string | undefined, required: boolean): string {
  const value = raw?.trim() ?? ''
  if (!value && !required) return ''
  try {
    if (!value || /[\s\\%?#@]/.test(raw ?? '') || !value.startsWith('https://')) {
      throw new Error()
    }
    const url = new URL(value)
    const authority = value.slice('https://'.length).replace(/\/+$/, '')
    const host = url.hostname
    if (
      url.username || url.password || url.search || url.hash || url.port === '0' ||
      !/^\/*$/.test(url.pathname) ||
      authority.toLowerCase().replace(/:443$/, '') !== url.host ||
      (!host.startsWith('[') && (host.length > 253 || !host.split('.').every(
        (label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label),
      )))
    ) {
      throw new Error()
    }
    return url.origin
  } catch {
    throw new Error(
      'VITE_API_BASE_URL must be an HTTPS backend origin without credentials, /api, other paths, queries, or fragments.',
    )
  }
}

export function apiUrl(path: string): string {
  try {
    if (!path.startsWith('/api/')) throw new Error()
    return parseApiBaseUrl(import.meta.env.VITE_API_BASE_URL, import.meta.env.PROD) + path
  } catch {
    throw new ApiError('The backend connection is not configured correctly. Please contact the site owner.')
  }
}

export function parseRetryAfter(value: string | null, now = Date.now()): number | null {
  if (value === null) return null
  const text = value.trim()
  if (/^\d+$/.test(text)) {
    const seconds = Number(text)
    return Number.isSafeInteger(seconds) ? seconds : null
  }
  // The legacy asctime HTTP form has no zone suffix, but still means GMT.
  const asctime = /^[A-Za-z]{3} [A-Za-z]{3} [ \d]\d \d{2}:\d{2}:\d{2} \d{4}$/.test(text)
  const timestamp = Date.parse(asctime ? text + ' GMT' : text)
  if (!Number.isFinite(timestamp)) return null
  const date = new Date(timestamp)
  const [weekday, day, month, year, time] = date.toUTCString().split(' ')
  const fullWeekday = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'][date.getUTCDay()]
  // Accept HTTP-date forms, not Date.parse's permissive numeric/date shortcuts.
  if (![
    date.toUTCString(),
    `${fullWeekday}, ${day}-${month}-${year.slice(-2)} ${time} GMT`,
    `${weekday.slice(0, -1)} ${month} ${String(date.getUTCDate()).padStart(2, ' ')} ${time} ${year}`,
  ].includes(text)) return null
  const seconds = Math.max(0, Math.ceil((timestamp - now) / 1000))
  return Number.isSafeInteger(seconds) ? seconds : null
}

export function describeValidationError(body: unknown): string {
  const fallback = 'The infrastructure configuration is invalid.'
  if (!body || typeof body !== 'object' || !('detail' in body) || !Array.isArray(body.detail)) {
    return fallback
  }
  const messages = body.detail.slice(0, 5).flatMap((issue) => {
    if (!issue || typeof issue !== 'object' || typeof issue.msg !== 'string') return []
    const location = Array.isArray(issue.loc)
      ? issue.loc.filter((part: unknown) =>
          (typeof part === 'string' && part !== 'body') ||
          (typeof part === 'number' && Number.isSafeInteger(part)),
        ).slice(0, 10).map((part: string | number) => String(part).slice(0, 80)).join('.')
      : ''
    return [(location ? `${location}: ${issue.msg}` : issue.msg).slice(0, 300)]
  })
  return messages.length ? `Invalid infrastructure configuration: ${messages.join(' ')}` : fallback
}

async function describeApiFailure(response: Response, path: string): Promise<string> {
  const retry = parseRetryAfter(response.headers.get('Retry-After'))
  const advice = retry === null ? '' : ` Try again in ${retry} seconds; availability may change.`
  switch (response.status) {
    case 413:
      return 'The submitted request exceeds the 512 KiB limit. Reduce the configuration size and try again.'
    case 422: {
      let body: unknown
      try {
        if (response.headers.get('content-type')?.includes('application/json')) body = await response.json()
      } catch {
        // Do not display malformed JSON, echoed input, or provider HTML.
      }
      return describeValidationError(body)
    }
    case 429:
      return retry === null
        ? 'Too many requests. Please wait before trying again.'
        : `Too many requests.${advice}`
    case 503:
      return (path === '/api/report'
        ? 'Report generation is temporarily unavailable or busy. Please try again.'
        : 'The backend is temporarily unavailable. Please try again.') + advice
    default:
      return 'The backend could not complete this request. Please try again later.'
  }
}

export function apiErrorMessage(error: unknown): string {
  return error instanceof ApiError
    ? error.message
    : 'The request could not be completed. Please try again.'
}

export async function requestApi<T>(
  path: string,
  options: RequestInit = {},
  readResponse: (response: Response) => Promise<T> = async (response) => {
    if (!response.headers.get('content-type')?.toLowerCase().includes('application/json')) {
      throw new ApiError(UNEXPECTED_RESPONSE)
    }
    return response.json()
  },
): Promise<T> {
  const controller = new AbortController()
  const callerSignal = options.signal
  const cancel = () => controller.abort()
  let timedOut = false
  callerSignal?.addEventListener('abort', cancel, { once: true })
  if (callerSignal?.aborted) controller.abort()
  const timer = setTimeout(() => {
    timedOut = true
    controller.abort()
  }, 90_000)
  try {
    controller.signal.throwIfAborted()
    const response = await fetch(apiUrl(path), {
      ...options, credentials: 'omit', signal: controller.signal,
    })
    if (!response.ok) throw new ApiError(await describeApiFailure(response, path))
    const result = await readResponse(response)
    controller.signal.throwIfAborted()
    return result
  } catch (error) {
    if (callerSignal?.aborted) throw new DOMException('Request cancelled.', 'AbortError')
    if (timedOut) {
      throw new ApiError('The backend is taking longer than expected. It may still be waking up. Please try again shortly.')
    }
    if (error instanceof ApiError) throw error
    if (error instanceof TypeError) {
      throw new ApiError('The backend could not be reached. Check your connection and try again. The free backend may still be waking up.')
    }
    throw new ApiError(UNEXPECTED_RESPONSE)
  } finally {
    clearTimeout(timer)
    callerSignal?.removeEventListener('abort', cancel)
  }
}
