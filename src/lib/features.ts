/**
 * URL feature extraction, mirroring research/features.py line for line.
 *
 * tests/feature_parity.test.ts compares this implementation against 120 vectors
 * produced by the Python version, so the model in the browser sees exactly the
 * numbers it was trained on.
 *
 * Every feature is computed from the URL string alone. No DNS, no HTTP, no page
 * content: the page has no server to ask.
 */

export const MULTI_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'me.uk', 'net.uk', 'sch.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au', 'id.au',
  'co.nz', 'net.nz', 'org.nz', 'govt.nz',
  'co.za', 'org.za', 'net.za', 'gov.za',
  'co.jp', 'or.jp', 'ne.jp', 'ac.jp', 'go.jp',
  'co.kr', 'or.kr', 'ne.kr', 'go.kr',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn', 'edu.cn',
  'com.eg', 'net.eg', 'org.eg', 'gov.eg', 'edu.eg', 'info.eg', 'science.eg',
  'com.sa', 'net.sa', 'org.sa', 'gov.sa', 'edu.sa',
  'com.tr', 'net.tr', 'org.tr', 'gov.tr', 'edu.tr',
  'com.mx', 'org.mx', 'gob.mx', 'com.ar', 'com.co', 'com.pe', 'com.ve',
  'com.sg', 'com.my', 'com.hk', 'com.tw', 'com.pk', 'com.bd', 'com.ng',
  'com.ua', 'com.pl', 'com.ru', 'co.in', 'net.in', 'org.in', 'gov.in',
  'co.il', 'org.il', 'co.id', 'or.id', 'co.th', 'in.th', 'co.ke', 'co.ma',
  'com.ph', 'com.vn', 'com.qa', 'com.kw', 'com.ae', 'co.ae', 'com.jo',
])

export const SHORTENERS = new Set([
  'bit.ly', 't.co', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 't.ly', 'tiny.cc',
  'bit.do', 's.id', 'lnkd.in', 'trib.al', 'v.gd', 'shorte.st', 'adf.ly',
])

export const SUSPICIOUS_WORDS = [
  'login', 'signin', 'sign-in', 'logon', 'verify', 'verification', 'secure',
  'security', 'account', 'update', 'confirm', 'password', 'passwd', 'billing',
  'invoice', 'payment', 'wallet', 'unlock', 'recover', 'support', 'helpdesk',
  'webscr', 'auth', 'session', 'token', 'banking', 'alert', 'suspend',
  'limited', 'restore', 'validate', 'authorize', 'refund', 'tax', 'delivery',
]

export const EXECUTABLE_EXTS = new Set([
  '.exe', '.scr', '.apk', '.msi', '.bat', '.cmd', '.com', '.pif', '.jar',
  '.vbs', '.js', '.zip', '.rar', '.7z', '.php', '.asp', '.aspx', '.cgi',
  '.pl', '.py', '.sh',
])

const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/

export interface Parts {
  scheme: string
  host: string
  port: number | null
  path: string
  query: string
}

export function splitUrl(input: string): Parts {
  let raw = input.trim()
  if (!raw.includes('://')) raw = 'http://' + raw

  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(raw)
  const scheme = schemeMatch ? schemeMatch[1].toLowerCase() : ''
  const rest = schemeMatch ? raw.slice(schemeMatch[0].length) : raw

  const authorityEnd = firstIndexOf(rest, ['/', '?', '#'])
  const authority = authorityEnd === -1 ? rest : rest.slice(0, authorityEnd)
  const afterAuthority = authorityEnd === -1 ? '' : rest.slice(authorityEnd)

  const hashAt = afterAuthority.indexOf('#')
  const beforeHash = hashAt === -1 ? afterAuthority : afterAuthority.slice(0, hashAt)
  const qAt = beforeHash.indexOf('?')
  const path = qAt === -1 ? beforeHash : beforeHash.slice(0, qAt)
  const query = qAt === -1 ? '' : beforeHash.slice(qAt + 1)

  let hostPart = authority
  const at = hostPart.lastIndexOf('@')
  if (at !== -1) hostPart = hostPart.slice(at + 1)

  let host = ''
  let portText = ''
  if (hostPart.startsWith('[')) {
    const close = hostPart.indexOf(']')
    host = close === -1 ? hostPart.slice(1) : hostPart.slice(1, close)
    const after = close === -1 ? '' : hostPart.slice(close + 1)
    if (after.startsWith(':')) portText = after.slice(1)
  } else {
    const colon = hostPart.lastIndexOf(':')
    if (colon !== -1) {
      host = hostPart.slice(0, colon)
      portText = hostPart.slice(colon + 1)
    } else {
      host = hostPart
    }
  }
  const port = /^\d+$/.test(portText) ? Number(portText) : null
  return { scheme, host: host.toLowerCase(), port, path, query }
}

function firstIndexOf(value: string, chars: string[]): number {
  let best = -1
  for (const ch of chars) {
    const idx = value.indexOf(ch)
    if (idx !== -1 && (best === -1 || idx < best)) best = idx
  }
  return best
}

export function registrableDomain(host: string): string {
  const clean = host.replace(/^\.+|\.+$/g, '').toLowerCase()
  if (!clean || IPV4.test(clean) || clean.includes(':')) return clean
  const labels = clean.split('.')
  if (labels.length <= 2) return clean
  const lastTwo = labels.slice(-2).join('.')
  if (MULTI_SUFFIXES.has(lastTwo) && labels.length >= 3) return labels.slice(-3).join('.')
  return lastTwo
}

export function shannonEntropy(value: string): number {
  if (!value) return 0
  const counts = new Map<string, number>()
  for (const ch of value) counts.set(ch, (counts.get(ch) ?? 0) + 1)
  let entropy = 0
  for (const count of counts.values()) {
    const p = count / value.length
    entropy -= p * Math.log2(p)
  }
  return entropy
}

function round4(value: number): number {
  return Math.round(value * 10000) / 10000
}

export interface FeatureContext {
  tldTable: Record<string, number>
  brands: string[]
}

export function extract(url: string, ctx: FeatureContext): Record<string, number> {
  const { scheme, host, port, path, query } = splitUrl(url)
  const full = `${scheme}://${host}${path}` + (query ? `?${query}` : '')
  const reg = registrableDomain(host)
  const hostLabels = host.split('.').filter(Boolean)
  let tld = hostLabels.length ? hostLabels[hostLabels.length - 1] : ''
  if (hostLabels.length >= 2) {
    const pair = `${hostLabels[hostLabels.length - 2]}.${tld}`
    if (MULTI_SUFFIXES.has(pair)) tld = pair
  }

  const tokens = host.match(/[a-z0-9]+/g) ?? []
  const lowerFull = full.toLowerCase()

  const hostOutsideReg = reg && host.endsWith(reg) ? host.slice(0, host.length - reg.length) : host
  const strippedHost = hostOutsideReg.replace(/-/g, '')
  const pathLower = path.toLowerCase()

  let brandInHost = 0
  for (const brand of ctx.brands) {
    if (brand.length >= 4 && strippedHost.includes(brand)) {
      brandInHost = 1
      break
    }
  }
  let brandInPath = 0
  for (const brand of ctx.brands) {
    if (brand.length >= 4 && pathLower.includes(brand)) {
      brandInPath = 1
      break
    }
  }

  const tldRisk = Object.prototype.hasOwnProperty.call(ctx.tldTable, tld)
    ? ctx.tldTable[tld]
    : 0.5

  const segments = path.split('/').filter(Boolean)
  const lastSegment = segments.length ? segments[segments.length - 1].toLowerCase() : ''
  const ext = lastSegment.includes('.') ? '.' + lastSegment.split('.').pop() : ''

  let specials = 0
  for (const ch of '%&=?~_') specials += countOf(full, ch)
  let digits = 0
  for (const ch of full) if (ch >= '0' && ch <= '9') digits += 1
  const length = Math.max(full.length, 1)

  const dots = countOf(host, '.')
  const regLabels = reg.split('.').length
  const subdomainDepth = Math.max(0, hostLabels.length - (regLabels === 3 ? 3 : 2))

  return {
    url_length: full.length,
    host_length: host.length,
    path_length: path.length,
    query_length: query.length,
    host_dots: dots,
    host_hyphens: countOf(host, '-'),
    host_digits: countDigits(host),
    subdomain_depth: subdomainDepth,
    host_tokens: tokens.length,
    longest_host_token: tokens.reduce((max, token) => Math.max(max, token.length), 0),
    host_entropy: round4(shannonEntropy(host)),
    is_ip_host: IPV4.test(host) || host.includes(':') ? 1 : 0,
    is_punycode: host.includes('xn--') ? 1 : 0,
    has_at_symbol: full.includes('@') ? 1 : 0,
    path_double_slash: path.includes('//') ? 1 : 0,
    query_params: query ? countOf(query, '&') + 1 : 0,
    path_segments: segments.length,
    suspicious_words: SUSPICIOUS_WORDS.filter((word) => lowerFull.includes(word)).length,
    brand_in_host: brandInHost,
    brand_in_path: brandInPath,
    tld_risk: tldRisk,
    is_https: scheme === 'https' ? 1 : 0,
    has_port: port ? 1 : 0,
    special_ratio: round4(specials / length),
    digit_ratio: round4(digits / length),
    has_executable_ext: EXECUTABLE_EXTS.has(ext) ? 1 : 0,
    is_shortener: SHORTENERS.has(reg) ? 1 : 0,
    url_slashes: countOf(full, '/'),
    path_is_root: (path === '' || path === '/') && !query ? 1 : 0,
  }
}

function countOf(value: string, ch: string): number {
  let total = 0
  for (const c of value) if (c === ch) total += 1
  return total
}

function countDigits(value: string): number {
  let total = 0
  for (const c of value) if (c >= '0' && c <= '9') total += 1
  return total
}

/** Levenshtein distance, used for the lookalike-domain check. */
export function editDistance(a: string, b: string): number {
  const rows = a.length + 1
  const cols = b.length + 1
  let prev = new Array<number>(cols)
  let curr = new Array<number>(cols)
  for (let j = 0; j < cols; j += 1) prev[j] = j
  for (let i = 1; i < rows; i += 1) {
    curr[0] = i
    for (let j = 1; j < cols; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1
      curr[j] = Math.min(prev[j] + 1, curr[j - 1] + 1, prev[j - 1] + cost)
    }
    const swap = prev
    prev = curr
    curr = swap
  }
  return prev[cols - 1]
}
