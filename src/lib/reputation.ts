/**
 * Reputation lookups against two Bloom filters built by
 * research/build_reputation.py:
 *
 *   blocklist - phishing.army snapshot, 19 Dec 2026, 108,427 registrable domains
 *   popular   - Tranco list YZQXG, top 50,000 domains
 *
 * Both are 1% false-positive filters, so a hit is evidence rather than proof.
 * A Bloom filter has no false negatives: if a domain is on the blocklist and the
 * filter says no, the data is stale, not the domain clean. The UI says both
 * things instead of implying the lookup is exact.
 */

export interface BloomFilter {
  m: number
  k: number
  n: number
  fpr: number
  bits: string
  source: string
  source_url: string
}

export interface ReputationFile {
  built_at: string
  hash: string
  blocklist: BloomFilter
  popular: BloomFilter
}

export type ReputationKind = 'blocklist' | 'popular'

export interface ReputationSnapshot {
  built_at: string
  sizeKb: number
  contains(kind: ReputationKind, domain: string): Promise<boolean>
  stats(kind: ReputationKind): { n: number; fpr: number; source: string }
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value)
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i)
  return bytes
}

async function probeIndices(domain: string, m: number, k: number): Promise<number[]> {
  const data = new TextEncoder().encode(domain)
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', data))
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength)
  const h1 = view.getBigUint64(0, false)
  const h2 = view.getBigUint64(8, false) | BigInt(1)
  const mod = BigInt(m)
  const indices: number[] = []
  for (let i = 0; i < k; i += 1) {
    indices.push(Number((h1 + BigInt(i) * h2) % mod))
  }
  return indices
}

async function containsIn(filter: BloomFilter, bytes: Uint8Array, domain: string): Promise<boolean> {
  const indices = await probeIndices(domain, filter.m, filter.k)
  for (const index of indices) {
    if ((bytes[index >> 3] & (1 << (index & 7))) === 0) return false
  }
  return true
}

export async function loadReputation(baseUrl: string): Promise<ReputationSnapshot> {
  const response = await fetch(`${baseUrl}model/reputation.json`)
  if (!response.ok) throw new Error(`reputation snapshot returned ${response.status}`)
  const text = await response.text()
  const file = JSON.parse(text) as ReputationFile
  const bytes: Record<ReputationKind, Uint8Array> = {
    blocklist: decodeBase64(file.blocklist.bits),
    popular: decodeBase64(file.popular.bits),
  }
  const cache = new Map<string, boolean>()

  return {
    built_at: file.built_at,
    sizeKb: Math.round(text.length / 1024),
    async contains(kind, domain) {
      const key = `${kind}:${domain}`
      const hit = cache.get(key)
      if (hit !== undefined) return hit
      const filter = kind === 'blocklist' ? file.blocklist : file.popular
      const result = await containsIn(filter, bytes[kind], domain)
      cache.set(key, result)
      return result
    },
    stats(kind) {
      const filter = kind === 'blocklist' ? file.blocklist : file.popular
      return { n: filter.n, fpr: filter.fpr, source: filter.source }
    },
  }
}
