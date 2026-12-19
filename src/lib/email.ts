/**
 * Email content analysis.
 *
 * There is no language model here on purpose. Every signal below is a rule over
 * the message as it arrived: header inconsistencies, authentication results,
 * link targets, display-name spoofing, attachment types and a small lexicon.
 * Each rule reports the exact string that tripped it, so an analyst can disagree
 * with the tool.
 *
 * Link risk is not a rule: every URL in the message is scored by the shipped URL
 * model, and the worst one enters the message score as-is.
 */

import type { Analysis, Band, ModelCard, RuleHit } from './model'
import { analyseUrl, bandFor, closestBrandDomain } from './model'
import type { ReputationSnapshot } from './reputation'

const URGENCY = [
  'urgent', 'immediately', 'within 24 hours', 'within 48 hours', 'account will be',
  'suspend', 'verify your', 'confirm your', 'unusual activity', 'act now',
  'final notice', 'expires', 'limited time', 'unauthorized', 'security alert',
  'failure to', 'last warning', 'restricted',
]

const CREDENTIAL_ASKS = [
  'enter your password', 'confirm your password', 'your one-time', 'verification code',
  'card number', 'cvv', 'social security', 'date of birth', 'confirm your identity',
  're-enter your', 'update your payment', 'billing information',
]

const EXECUTABLE = ['.exe', '.scr', '.js', '.vbs', '.jar', '.apk', '.msi', '.bat', '.cmd', '.zip', '.rar', '.iso', '.lnk', '.hta']

export interface EmailLink {
  href: string
  text: string
  host: string
  risk: number
  band: Band
  analysis: Analysis
}

export interface EmailAddress {
  raw: string
  name: string
  address: string
  domain: string
}

export interface EmailAnalysis {
  looksLikeHeaders: boolean
  headers: Record<string, string>
  from: EmailAddress
  replyTo: EmailAddress | null
  returnPath: EmailAddress | null
  subject: string
  auth: { spf: string; dkim: string; dmarc: string } | null
  links: EmailLink[]
  attachments: string[]
  signals: RuleHit[]
  risk: number
  band: Band
  words: number
}

export const EMAIL_RULES: Record<string, { weight: number; label: string }> = {
  blocklist_sender: { weight: 0.75, label: 'Sender domain on the phishing blocklist' },
  lookalike_sender: { weight: 0.55, label: 'Sender domain imitates a popular domain' },
  display_name_spoof: { weight: 0.5, label: 'Display name claims a brand the domain is not' },
  auth_fail: { weight: 0.45, label: 'SPF, DKIM or DMARC failed' },
  external_form: { weight: 0.5, label: 'Form posts credentials to another domain' },
  exec_attachment: { weight: 0.45, label: 'Executable attachment' },
  link_text_mismatch: { weight: 0.4, label: 'Link text shows a different site than it opens' },
  credential_ask: { weight: 0.35, label: 'Message asks for a password, code or card' },
  reply_to_mismatch: { weight: 0.3, label: 'Reply-To leaves the sender domain' },
  urgency: { weight: 0.22, label: 'Pressure language' },
}

function parseAddress(raw: string): EmailAddress {
  const value = (raw ?? '').trim()
  const match = /^(.*?)<([^>]+)>/.exec(value)
  let name = ''
  let address = value
  if (match) {
    name = match[1].trim().replace(/^["']|["']$/g, '')
    address = match[2].trim()
  }
  const at = address.lastIndexOf('@')
  const domain = at === -1 ? '' : address.slice(at + 1).toLowerCase().replace(/[>,;\s].*$/, '')
  return { raw: value, name, address: address.toLowerCase(), domain }
}

function splitHeaders(raw: string): { headers: Record<string, string>; body: string; looksLikeHeaders: boolean } {
  const normalised = raw.replace(/\r\n/g, '\n')
  const cut = normalised.indexOf('\n\n')
  const head = cut === -1 ? '' : normalised.slice(0, cut)
  const body = cut === -1 ? normalised : normalised.slice(cut + 2)
  const looksLikeHeaders = /^(from|to|subject|reply-to|return-path|received|authentication-results):/im.test(head)
  const headers: Record<string, string> = {}
  if (!looksLikeHeaders) return { headers, body: normalised, looksLikeHeaders }

  let current = ''
  for (const line of head.split('\n')) {
    if (/^\s/.test(line) && current) {
      headers[current] = `${headers[current]} ${line.trim()}`.trim()
      continue
    }
    const idx = line.indexOf(':')
    if (idx === -1) continue
    current = line.slice(0, idx).trim().toLowerCase()
    headers[current] = line.slice(idx + 1).trim()
  }
  return { headers, body, looksLikeHeaders }
}

function htmlToText(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<\/(p|div|tr|li|h[1-6])>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/[ \t]+/g, ' ')
    .trim()
}

export function extractLinks(body: string): { href: string; text: string }[] {
  const found: { href: string; text: string }[] = []
  const anchor = /<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi
  let match: RegExpExecArray | null
  while ((match = anchor.exec(body)) !== null) {
    found.push({ href: match[1].trim(), text: htmlToText(match[2]).trim() })
  }
  const bare = /\bhttps?:\/\/[^\s<>"')]+/gi
  while ((match = bare.exec(body)) !== null) {
    const href = match[0].replace(/[.,;:]+$/, '')
    if (!found.some((link) => link.href === href)) found.push({ href, text: '' })
  }
  return found
}

function hostOf(url: string): string {
  try {
    const withScheme = url.includes('://') ? url : `http://${url}`
    return new URL(withScheme).hostname.toLowerCase()
  } catch {
    return ''
  }
}

function findForms(body: string): { action: string; hasPassword: boolean }[] {
  const forms: { action: string; hasPassword: boolean }[] = []
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi
  let match: RegExpExecArray | null
  while ((match = formRe.exec(body)) !== null) {
    const actionMatch = /action\s*=\s*["']([^"']*)["']/i.exec(match[1])
    forms.push({
      action: actionMatch ? actionMatch[1] : '',
      hasPassword: /type\s*=\s*["']password["']/i.test(match[2]),
    })
  }
  return forms
}

function findAttachments(headers: Record<string, string>, body: string): string[] {
  const names: string[] = []
  const source = `${headers['content-disposition'] ?? ''}\n${body}`
  const re = /filename\*?\s*=\s*"?([^";\n]+)"?/gi
  let match: RegExpExecArray | null
  while ((match = re.exec(source)) !== null) {
    const name = match[1].trim()
    if (name && !names.includes(name)) names.push(name)
  }
  return names
}

function parseAuthResults(headers: Record<string, string>): { spf: string; dkim: string; dmarc: string } | null {
  const raw = headers['authentication-results']
  if (!raw) return null
  const pick = (key: string) => {
    const re = new RegExp(`${key}\\s*=\\s*([a-z]+)`, 'i')
    const match = re.exec(raw)
    return match ? match[1].toLowerCase() : 'none'
  }
  return { spf: pick('spf'), dkim: pick('dkim'), dmarc: pick('dmarc') }
}

export async function analyseEmail(
  raw: string,
  card: ModelCard,
  reputation: ReputationSnapshot | null,
): Promise<EmailAnalysis> {
  const { headers, body, looksLikeHeaders } = splitHeaders(raw)
  const from = parseAddress(headers['from'] ?? '')
  const replyTo = headers['reply-to'] ? parseAddress(headers['reply-to']) : null
  const returnPath = headers['return-path'] ? parseAddress(headers['return-path']) : null
  const subject = headers['subject'] ?? ''
  const auth = parseAuthResults(headers)
  const text = htmlToText(body)
  const lowerText = `${subject}\n${text}`.toLowerCase()

  const rawLinks = extractLinks(body)
  const links: EmailLink[] = []
  for (const link of rawLinks.slice(0, 40)) {
    if (!/^https?:\/\//i.test(link.href)) continue
    const analysis = await analyseUrl(link.href, card, reputation)
    links.push({
      href: link.href,
      text: link.text,
      host: analysis.host,
      risk: analysis.risk,
      band: analysis.band,
      analysis,
    })
  }
  links.sort((a, b) => b.risk - a.risk)

  const attachments = findAttachments(headers, body)
  const forms = findForms(body)
  const signals: RuleHit[] = []
  const add = (id: keyof typeof EMAIL_RULES, fired: boolean, detail: string) => {
    const meta = EMAIL_RULES[id]
    signals.push({ id, label: meta.label, weight: meta.weight, fired, detail })
  }

  const fromOnBlocklist = reputation && from.domain
    ? await reputation.contains('blocklist', from.domain)
    : null
  const brandInName = from.name
    ? card.brands.find((brand) => brand.length >= 4 && from.name.toLowerCase().includes(brand))
    : undefined
  const brandDomain = brandInName ? card.brand_domains[brandInName] : undefined
  const displayNameSpoof = Boolean(brandDomain && from.domain && brandDomain !== from.domain)

  add('blocklist_sender', fromOnBlocklist === true,
    from.domain
      ? `${from.domain} ${fromOnBlocklist ? 'is' : 'is not'} in the 19 Dec blocklist snapshot.`
      : 'No sender address in the message.')

  const senderNeighbour = from.domain
    ? closestBrandDomain(from.domain, card.brand_domains)
    : null
  const lookalikeFrom = Boolean(senderNeighbour && senderNeighbour.distance > 0 && senderNeighbour.distance <= 2)
  add('lookalike_sender', lookalikeFrom,
    senderNeighbour
      ? senderNeighbour.distance === 0
        ? `Sender domain is the real ${senderNeighbour.domain}.`
        : `Sender domain is ${senderNeighbour.distance} edit${senderNeighbour.distance === 1 ? '' : 's'} from ${senderNeighbour.domain}.`
      : 'No well-known domain is close to the sender domain.')

  add('display_name_spoof', displayNameSpoof,
    displayNameSpoof
      ? `Display name mentions "${brandInName}" but the message comes from ${from.domain}.`
      : 'Display name does not claim a brand the domain is not.')

  const failing = auth
    ? (['spf', 'dkim', 'dmarc'] as const).filter((key) => ['fail', 'softfail'].includes(auth[key]))
    : []
  add('auth_fail', failing.length > 0,
    auth
      ? failing.length
        ? `${failing.join(', ').toUpperCase()} reported ${failing.map((k) => auth[k]).join('/')}.`
        : 'SPF, DKIM and DMARC all passed.'
      : 'No Authentication-Results header, so authentication is unverified.')

  const externalForm = forms.find((form) => form.hasPassword && form.action && hostOf(form.action) !== from.domain && !hostOf(form.action).endsWith(from.domain))
  add('external_form', Boolean(externalForm),
    externalForm
      ? `A password form posts to ${hostOf(externalForm.action) || externalForm.action}.`
      : 'No password form posting off-domain.')

  const execAttachment = attachments.find((name) => EXECUTABLE.some((ext) => name.toLowerCase().endsWith(ext)))
  add('exec_attachment', Boolean(execAttachment),
    execAttachment ? `${execAttachment} is an executable archive or script.` : 'No executable attachments.')

  const mismatch = links.find((link) => {
    if (!link.text) return false
    const textHost = hostOf(link.text)
    return textHost !== '' && textHost !== link.host
  })
  add('link_text_mismatch', Boolean(mismatch),
    mismatch ? `Text shows ${hostOf(mismatch.text)} but the link opens ${mismatch.host}.` : 'Link text matches where the links go.')

  const ask = CREDENTIAL_ASKS.find((phrase) => lowerText.includes(phrase))
  add('credential_ask', Boolean(ask), ask ? `Body contains "${ask}".` : 'No credential request found.')

  add('reply_to_mismatch', Boolean(replyTo && from.domain && replyTo.domain && replyTo.domain !== from.domain),
    replyTo && from.domain && replyTo.domain && replyTo.domain !== from.domain
      ? `Replies go to ${replyTo.domain}, not ${from.domain}.`
      : 'Reply-To stays on the sender domain.')

  const urgencyHits = URGENCY.filter((phrase) => lowerText.includes(phrase))
  add('urgency', urgencyHits.length >= 2,
    urgencyHits.length
      ? `${urgencyHits.length} pressure phrase${urgencyHits.length === 1 ? '' : 's'}: ${urgencyHits.slice(0, 3).join(', ')}.`
      : 'No pressure language.')

  let risk = links.length ? links[0].risk : 0
  for (const signal of signals) {
    if (signal.fired) risk = 1 - (1 - risk) * (1 - signal.weight)
  }

  return {
    looksLikeHeaders,
    headers,
    from,
    replyTo,
    returnPath,
    subject,
    auth,
    links,
    attachments,
    signals,
    risk,
    band: bandFor(risk, card),
    words: text ? text.split(/\s+/).filter(Boolean).length : 0,
  }
}
