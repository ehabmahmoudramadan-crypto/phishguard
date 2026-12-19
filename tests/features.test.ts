import { describe, expect, it } from 'vitest'
import fixture from './feature_parity.json'
import { editDistance, extract, registrableDomain, splitUrl } from '../src/lib/features'
import { bandFor, caseIdFor, closestBrandDomain, sigmoid } from '../src/lib/model'

const card = {
  bands: { guarded: 0.4125, elevated: 0.825, high: 0.9125 },
} as never

describe('feature parity with research/features.py', () => {
  it('reproduces every Python feature vector', () => {
    const keys = fixture.keys
    let worst = 0
    let worstCase = ''
    for (const testCase of fixture.cases) {
      const vector = extract(testCase.url, {
        tldTable: fixture.tld_table as Record<string, number>,
        brands: fixture.brands as string[],
      })
      keys.forEach((key, index) => {
        const expected = (testCase.features as number[])[index]
        const actual = vector[key]
        const delta = Math.abs(actual - expected)
        if (delta > worst) {
          worst = delta
          worstCase = `${testCase.url} ${key}: expected ${expected}, got ${actual}`
        }
      })
    }
    expect(worst, worstCase).toBeLessThan(5e-4)
  })
})

describe('url parsing', () => {
  it('splits host, path and query without the URL API', () => {
    expect(splitUrl('https://Example.COM:8443/a/b?x=1#frag')).toEqual({
      scheme: 'https',
      host: 'example.com',
      port: 8443,
      path: '/a/b',
      query: 'x=1',
    })
  })

  it('assumes http when the scheme is missing', () => {
    expect(splitUrl('example.com/login').scheme).toBe('http')
  })

  it('resolves two-level suffixes', () => {
    expect(registrableDomain('login.secure.barclays.co.uk')).toBe('barclays.co.uk')
    expect(registrableDomain('a.b.example.com')).toBe('example.com')
  })
})

describe('scoring helpers', () => {
  it('maps risk onto bands at the shipped cut points', () => {
    expect(bandFor(0.1, card)).toBe('clear')
    expect(bandFor(0.5, card)).toBe('guarded')
    expect(bandFor(0.83, card)).toBe('elevated')
    expect(bandFor(0.99, card)).toBe('high')
  })

  it('keeps the sigmoid stable at the extremes', () => {
    expect(sigmoid(0)).toBeCloseTo(0.5, 6)
    expect(sigmoid(50)).toBeCloseTo(1, 6)
    expect(sigmoid(-50)).toBeCloseTo(0, 6)
  })

  it('gives the same case id for the same URL', () => {
    expect(caseIdFor('https://a.example.com/x')).toBe(caseIdFor('https://a.example.com/x'))
    expect(caseIdFor('https://a.example.com/x')).not.toBe(caseIdFor('https://a.example.com/y'))
  })

  it('measures lookalike distance against known domains', () => {
    const domains = { paypal: 'paypal.com', microsoft: 'microsoft.com' }
    expect(closestBrandDomain('paypal.com', domains)).toEqual({ domain: 'paypal.com', distance: 0 })
    expect(closestBrandDomain('paypa1.com', domains)?.domain).toBe('paypal.com')
    expect(editDistance('paypa1', 'paypal')).toBe(1)
  })
})
