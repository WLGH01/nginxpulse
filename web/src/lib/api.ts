let unauthorizedHandler: (() => void) | null = null

export function setUnauthorizedHandler(fn: (() => void) | null) {
  unauthorizedHandler = fn
}

export function isAbortError(err: unknown): boolean {
  return !!err && typeof err === 'object' && (err as { name?: string }).name === 'AbortError'
}

export function createRequestGuard() {
  let controller: AbortController | null = null
  let seq = 0

  return {
    next() {
      controller?.abort()
      controller = new AbortController()
      const currentSeq = ++seq
      return {
        signal: controller.signal,
        isCurrent: () => currentSeq === seq,
      }
    },
    cancel() {
      seq++
      controller?.abort()
      controller = null
    },
  }
}

export async function apiFetch<T = any>(url: string, opts: RequestInit = {}): Promise<T> {
  const res = await fetch(url, {
    credentials: 'include',
    headers: {
      'Content-Type': 'application/json',
      ...(opts.headers || {}),
    },
    ...opts,
  })
  const text = await res.text()
  let data: any = {}
  try {
    data = text ? JSON.parse(text) : {}
  } catch {
    data = { error: text }
  }
  if (!res.ok) {
    if (res.status === 401 && unauthorizedHandler && !url.startsWith('/api/auth/')) {
      unauthorizedHandler()
    }
    const err: any = new Error(data?.error || `HTTP ${res.status}`)
    err.status = res.status
    err.data = data
    throw err
  }
  return data as T
}

export function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1)
  const val = bytes / Math.pow(1024, i)
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[i]}`
}

export function formatBandwidth(kbps: number): string {
  if (!kbps || kbps <= 0) return '0 KB/s'
  const mbps = (kbps * 8) / 1024
  if (mbps >= 1) return `${mbps.toFixed(2)} Mbps`
  return `${kbps.toFixed(1)} KB/s`
}

export function formatNum(n: number): string {
  if (n == null || isNaN(n)) return '0'
  return new Intl.NumberFormat('en-US').format(Math.round(n))
}

export function formatTime(ts: number, range = '24h'): string {
  const d = new Date(ts * 1000)
  const pad = (v: number) => String(v).padStart(2, '0')
  if (range === '7d' || range === '30d' || range === '90d') {
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:00`
  }
  return `${pad(d.getHours())}:${pad(d.getMinutes())}`
}

export function formatFullTime(ts: number): string {
  const d = new Date(ts * 1000)
  const pad = (v: number) => String(v).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function statusBadgeClass(status: number): string {
  if (status >= 200 && status < 300) return 'bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 border-emerald-500/25'
  if (status >= 300 && status < 400) return 'bg-blue-500/15 text-blue-600 dark:text-blue-400 border-blue-500/25'
  if (status >= 400 && status < 500) return 'bg-amber-500/15 text-amber-600 dark:text-amber-400 border-amber-500/25'
  return 'bg-rose-500/15 text-rose-600 dark:text-rose-400 border-rose-500/25'
}

export function ispBadgeClass(isp: string): string {
  if (!isp || isp === '未知') return 'bg-zinc-500/15 text-zinc-500 border-zinc-500/20'
  if (isp.includes('电信')) return 'bg-blue-500/15 text-blue-500 dark:text-blue-400 border-blue-500/25'
  if (isp.includes('联通')) return 'bg-rose-500/15 text-rose-500 dark:text-rose-400 border-rose-500/25'
  if (isp.includes('移动')) return 'bg-emerald-500/15 text-emerald-500 dark:text-emerald-400 border-emerald-500/25'
  if (isp.includes('Cloudflare') || isp.includes('腾讯') || isp.includes('阿里') || isp.includes('AWS') || isp.includes('Google')) {
    return 'bg-violet-500/15 text-violet-500 dark:text-violet-400 border-violet-500/25'
  }
  return 'bg-indigo-500/15 text-indigo-500 dark:text-indigo-400 border-indigo-500/25'
}

export function countryFlag(country: string): string {
  const map: Record<string, string> = {
    中国: '🇨🇳',
    美国: '🇺🇸',
    日本: '🇯🇵',
    新加坡: '🇸🇬',
    德国: '🇩🇪',
    英国: '🇬🇧',
    法国: '🇫🇷',
    韩国: '🇰🇷',
    加拿大: '🇨🇦',
    澳大利亚: '🇦🇺',
    荷兰: '🇳🇱',
    俄罗斯: '🇷🇺',
    内网: '🏠',
  }
  return map[country] || '🌐'
}
