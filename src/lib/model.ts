/**
 * Scoring. The shipped model is a logistic regression exported from
 * research/train.py; this file only multiplies and adds, so what the page shows
 * is the trained model's own arithmetic.
 *
 * Two numbers come out of an analysis:
 *
 *   probability - the model alone, P(phishing) for the URL.
 *   risk        - the model combined with hard signals (blocklist hit,
 *                 lookalike domain, IP host, ...) through a noisy-or:
 *                 risk = 1 - (1 - p) * prod(1 - w_i) over the signals that fired.
 *
 * The weights are listed in the model card, so nothing about the combination is
 * hidden behind a magic number.
 */

import { editDistance, extract, registrableDomain, splitUrl } from './features'
import type { ReputationSnapshot } from './reputation'

export interface ModelFeature {
  key: string
  label: string
  unit: string
}

export interface ModelCard {
  schema: number
  built_at: string
  shipped_model: string
  why_shipped: string
  features: ModelFeature[]
  scaler: { mean: number[]; scale: number[] }
  weights: number[]
  bias: number
  threshold: number
  threshold_selection: {
    method: string
    validation_f1: number
    validation_fpr: number
    validation_recall: number
    validation_rows: number
  }
  bands: { guarded: number; elevated: number; high: number }
  tld_prior: { global_rate: number; table: Record<string, number> }
  brands: string[]
  brand_domains: Record<string, string>
  shorteners: string[]
  suspicious_words: string[]
  executable_exts: string[]
  metrics: Record<string, ModelMetrics>
  shap_rank: { feature: string; mean_abs_shap: number }[]
  operating_curve: OperatingPoint[]
  dataset: Record<string, unknown>
  test_set: { n: number; phishing_rate: number; domains: number; split: string }
}

export interface ModelMetrics {
  domain_split: SplitMetrics
  random_split: SplitMetrics
  fit_seconds: number
  single_url_ms: number
  fit_rows: number
}

export interface SplitMetrics {
  accuracy: number
  precision: number
  recall: number
  f1: number
  roc_auc: number
  false_positive_rate: number
  tp: number
  fp: number
  tn: number
  fn: number
}

export interface OperatingPoint {
  threshold: number
  val_fpr: number
  val_recall: number
  val_f1: number
  probe_phish_rate: number
  probe_benign_rate: number
}

export type Band = 'clear' | 'guarded' | 'elevated' | 'high'

export const BAND_LABEL: Record<Band, string> = {
  clear: 'No signal',
  guarded: 'Low',
  elevated: 'Suspicious',
  high: 'Phishing',
}

export interface Contribution {
  key: string
  label: string
  unit: string
  value: number
  z: number
  logit: number
  direction: 'raises' | 'lowers'
}

export interface RuleHit {
  id: string
  label: string
  weight: number
  fired: boolean
  detail: string
}

export interface Analysis {
  input: string
  caseId: string
  host: string
  registrable: string
  probability: number
  risk: number
  band: Band
  contributions: Contribution[]
  features: Record<string, number>
  rules: RuleHit[]
  closestDomain: { domain: string; distance: number } | null
  onBlocklist: boolean | null
  onPopular: boolean | null
}

export const RULE_WEIGHTS: Record<string, { weight: number; label: string }> = {
  blocklist: { weight: 0.9, label: 'Domain on the phishing blocklist' },
  lookalike: { weight: 0.55, label: 'Lookalike of a popular domain' },
  brand_outside: { weight: 0.4, label: 'Brand name outside the domain' },
  punycode: { weight: 0.4, label: 'Punycode (non-Latin) host' },
  ip_host: { weight: 0.35, label: 'Host is an IP address' },
  exec_ext: { weight: 0.3, label: 'Executable or script in the path' },
  at_symbol: { weight: 0.3, label: 'Embedded credentials ("@")' },
  cred_words: { weight: 0.25, label: 'Two or more credential words' },
  shortener: { weight: 0.18, label: 'URL shortener hides the destination' },
}

export function bandFor(risk: number, card: ModelCard): Band {
  if (risk >= card.bands.high) return 'high'
  if (risk >= card.bands.elevated) return 'elevated'
  if (risk >= card.bands.guarded) return 'guarded'
  return 'clear'
}

export function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x))
}

/** Deterministic case id, so the same URL always files under the same id. */
export function caseIdFor(url: string): string {
  let hash = 0x811c9dc5
  for (let i = 0; i < url.length; i += 1) {
    hash ^= url.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return 'PG-' + hash.toString(16).toUpperCase().padStart(8, '0').slice(0, 6)
}

export async function analyseUrl(
  url: string,
  card: ModelCard,
  reputation: ReputationSnapshot | null,
): Promise<Analysis> {
  const features = extract(url, { tldTable: card.tld_prior.table, brands: card.brands })

  let logit = card.bias
  const contributions: Contribution[] = card.features.map((feature, index) => {
    const value = features[feature.key] ?? 0
    const z = (value - card.scaler.mean[index]) / card.scaler.scale[index]
    const part = z * card.weights[index]
    logit += part
    return {
      key: feature.key,
      label: feature.label,
      unit: feature.unit,
      value,
      z,
      logit: part,
      direction: part >= 0 ? 'raises' : 'lowers',
    }
  })
  contributions.sort((a, b) => Math.abs(b.logit) - Math.abs(a.logit))

  const probability = sigmoid(logit)
  const parts = splitUrl(url)
  const reg = registrableDomain(parts.host)

  const onBlocklist = reputation ? await reputation.contains('blocklist', reg) : null
  const onPopular = reputation ? await reputation.contains('popular', reg) : null
  const closest = closestBrandDomain(reg, card.brand_domains)

  const rules: RuleHit[] = []
  const push = (id: keyof typeof RULE_WEIGHTS, fired: boolean, detail: string) => {
    const meta = RULE_WEIGHTS[id]
    rules.push({ id, label: meta.label, weight: meta.weight, fired, detail })
  }

  push('blocklist', onBlocklist === true,
    onBlocklist === true
      ? `${reg} is in the 19 Dec snapshot of the phishing.army blocklist.`
      : onBlocklist === null
        ? 'Blocklist snapshot not loaded.'
        : `${reg} is not in the 19 Dec blocklist snapshot.`)
  push('lookalike', closest !== null && closest.distance > 0 && closest.distance <= 2,
    closest
      ? closest.distance === 0
        ? `Registrable domain is exactly ${closest.domain}.`
        : `Closest popular domain is ${closest.domain} (${closest.distance} edit${closest.distance === 1 ? '' : 's'} away).`
      : 'No popular domain within two edits.')
  push('brand_outside',
    features.brand_in_host === 1 || features.brand_in_path === 1,
    features.brand_in_host === 1
      ? 'A popular brand name appears in the host but not as its registrable domain.'
      : features.brand_in_path === 1
        ? 'A popular brand name appears in the path.'
        : 'No brand name outside the registrable domain.')
  push('punycode', features.is_punycode === 1,
    features.is_punycode === 1 ? 'Host contains an xn-- (punycode) label.' : 'Host is plain ASCII.')
  push('ip_host', features.is_ip_host === 1,
    features.is_ip_host === 1 ? 'The URL points at an IP address instead of a name.' : 'Host is a name.')
  push('exec_ext', features.has_executable_ext === 1,
    features.has_executable_ext === 1 ? 'The path ends in an executable or script extension.' : 'No executable extension in the path.')
  push('at_symbol', features.has_at_symbol === 1,
    features.has_at_symbol === 1 ? 'The URL contains "@", which browsers treat as credentials.' : 'No "@" in the URL.')
  push('cred_words', features.suspicious_words >= 2,
    `${features.suspicious_words} credential or urgency word${features.suspicious_words === 1 ? '' : 's'} in the URL.`)
  push('shortener', features.is_shortener === 1,
    features.is_shortener === 1 ? `${reg} is a known link shortener.` : 'Not a known link shortener.')

  let risk = probability
  for (const rule of rules) {
    if (rule.fired) risk = 1 - (1 - risk) * (1 - rule.weight)
  }

  return {
    input: url,
    caseId: caseIdFor(url),
    host: parts.host,
    registrable: reg,
    probability,
    risk,
    band: bandFor(risk, card),
    contributions,
    features,
    rules,
    closestDomain: closest,
    onBlocklist,
    onPopular,
  }
}

/** Nearest well-known registrable domain, measured on the domain label only. */
export function closestBrandDomain(
  registrable: string,
  brandDomains: Record<string, string>,
): { domain: string; distance: number } | null {
  if (!registrable || registrable.includes(':')) return null
  const label = registrable.split('.')[0]
  let best: { domain: string; distance: number } | null = null
  for (const domain of Object.values(brandDomains)) {
    const candidateLabel = domain.split('.')[0]
    if (domain === registrable) return { domain, distance: 0 }
    if (Math.abs(candidateLabel.length - label.length) > 2) continue
    const distance = editDistance(label, candidateLabel)
    if (distance <= 2 && (!best || distance < best.distance)) {
      best = { domain, distance }
    }
  }
  return best
}
