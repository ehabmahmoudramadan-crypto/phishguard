import { useCallback, useEffect, useRef, useState } from 'react'
import type { Analysis, Band, ModelCard } from '../lib/model'
import { BAND_LABEL, analyseUrl } from '../lib/model'
import type { EmailAnalysis } from '../lib/email'
import { analyseEmail } from '../lib/email'
import type { ReputationSnapshot } from '../lib/reputation'
import { BandChip, Contributions, Panel, SignalList, SkeletonRows, Stat } from '../components/ui'
import { useCountUp } from '../lib/motion'
import type { ResearchData } from './ResearchView'

const EXAMPLES: { label: string; value: string }[] = [
  { label: 'live feed URL', value: 'http://couriersplease.addllt.com/' },
  { label: 'lookalike', value: 'https://microsoft-login-verify.com/account/security' },
  { label: 'popular domain', value: 'https://www.theguardian.com/world' },
  { label: 'ip host', value: 'http://185.203.116.14/wp-content/login.php' },
]

const SAMPLE_EMAIL = `From: "PayPal Service" <service@paypal-secure-check.com>
Reply-To: recovery@mailbox-verify.net
Subject: Your account will be limited within 24 hours
Authentication-Results: mx.google.com; spf=softfail; dkim=none; dmarc=fail
Content-Type: text/html; charset="utf-8"

<table><tr><td>
  <p>Dear customer, we detected unusual activity on your account.</p>
  <p>Please confirm your identity within 24 hours or your account will be suspended.</p>
  <p><a href="http://paypal.com.account-verify.info/login">https://www.paypal.com/login</a></p>
  <p>Enter your password and card number to restore access.</p>
</td></tr></table>`

type Tab = 'url' | 'email'

export default function AnalyzeView({
  card,
  reputation,
  repError,
  preset,
  research,
}: {
  card: ModelCard | null
  reputation: ReputationSnapshot | null
  repError: string | null
  preset: string | null
  research: ResearchData | null
}) {
  const [tab, setTab] = useState<Tab>('url')
  const [input, setInput] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [analysis, setAnalysis] = useState<Analysis | null>(null)
  const [email, setEmail] = useState<EmailAnalysis | null>(null)
  const [showAllFeatures, setShowAllFeatures] = useState(false)
  const [selectedLink, setSelectedLink] = useState<string | null>(null)
  const fieldRef = useRef<HTMLTextAreaElement | null>(null)

  const run = useCallback(
    async (raw: string, mode: Tab) => {
      if (!card) return
      const value = raw.trim()
      if (!value) {
        setError('Nothing to analyze yet. Paste a URL or a whole email.')
        return
      }
      if (mode === 'url') {
        const host = value.replace(/^https?:\/\//i, '').split(/[/?#]/)[0]
        if (!host.includes('.') && !/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
          setError(`"${host}" has no dot in it, so it is not a hostname. Try something like example.com/login.`)
          return
        }
      }
      setError(null)
      setBusy(true)
      setSelectedLink(null)
      try {
        if (mode === 'url') {
          const result = await analyseUrl(value, card, reputation)
          setAnalysis(result)
          setEmail(null)
        } else {
          const result = await analyseEmail(value, card, reputation)
          setEmail(result)
          setAnalysis(null)
          setSelectedLink(result.links[0]?.href ?? null)
        }
      } finally {
        setBusy(false)
      }
    },
    [card, reputation],
  )

  // A case can be linked straight in: ?u=<encoded url> analyzes on load.
  useEffect(() => {
    if (!card) return
    const fromQuery = new URLSearchParams(window.location.search).get('u')
    const target = preset ?? fromQuery
    if (!target) return
    setTab('url')
    setInput(target)
    void run(target, 'url')
  }, [preset, card, run])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === '/' && document.activeElement?.tagName !== 'TEXTAREA') {
        event.preventDefault()
        fieldRef.current?.focus()
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const onSubmit = (event: React.FormEvent) => {
    event.preventDefault()
    void run(input, tab)
  }

  return (
    <main className="page" id="main">
      {!analysis && !email && card ? <Hero card={card} research={research} /> : null}

      <form className="analyzer" onSubmit={onSubmit}>
        <div className="analyzer-head">
          <div className="segmented" role="group" aria-label="Input type">
            <button type="button" aria-pressed={tab === 'url'} onClick={() => setTab('url')}>
              URL
            </button>
            <button type="button" aria-pressed={tab === 'email'} onClick={() => setTab('email')}>
              Email
            </button>
          </div>
          <span className="panel-hint">
            {tab === 'url' ? 'press / to focus, enter to run' : 'ctrl or cmd + enter to run'}
          </span>
        </div>

        <div className="analyzer-body">
          {tab === 'url' ? (
            <textarea
              ref={fieldRef}
              className="field url"
              value={input}
              spellCheck={false}
              placeholder="https://example.com/account/verify?session=..."
              aria-label="URL to analyze"
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !event.shiftKey) {
                  event.preventDefault()
                  void run(input, 'url')
                }
              }}
            />
          ) : (
            <textarea
              ref={fieldRef}
              className="field email"
              value={input}
              spellCheck={false}
              placeholder={'Paste the raw message, headers included if you have them:\n\nFrom: "Support" <help@example.com>\nSubject: ...\n\n...'}
              aria-label="Raw email to analyze"
              onChange={(event) => setInput(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) {
                  event.preventDefault()
                  void run(input, 'email')
                }
              }}
            />
          )}

          <div className="analyzer-actions">
            <button className="btn btn-primary" type="submit" disabled={busy || !card}>
              {busy ? 'Analyzing...' : tab === 'url' ? 'Analyze URL' : 'Analyze email'}
            </button>
            {tab === 'url' ? (
              <span className="kbd">enter</span>
            ) : (
              <button
                className="btn"
                type="button"
                onClick={() => {
                  setInput(SAMPLE_EMAIL)
                  void run(SAMPLE_EMAIL, 'email')
                }}
              >
                Load a worked example
              </button>
            )}
            <div className="examples">
              {tab === 'url'
                ? EXAMPLES.map((example) => (
                    <button
                      key={example.label}
                      type="button"
                      className="chip"
                      onClick={() => {
                        setInput(example.value)
                        void run(example.value, 'url')
                      }}
                    >
                      {example.label}
                    </button>
                  ))
                : null}
            </div>
          </div>

          {error ? <div className="form-error" role="alert">{error}</div> : null}
          {!card ? <div className="mt-16"><SkeletonRows rows={2} /></div> : null}
          {card && !reputation && !repError ? (
            <div className="mt-8 tiny muted">
              Loading the reputation snapshot (108,427 blocklisted domains, 50,000 popular ones). Scoring works
              without it; the blocklist row will read "not loaded" until it arrives.
            </div>
          ) : null}
          {repError ? (
            <div className="note danger mt-8">
              The reputation snapshot failed to load ({repError}). The model still scores URLs, but blocklist and
              popular-domain checks are unavailable in this session.
            </div>
          ) : null}
        </div>
      </form>

      {analysis ? <UrlResult analysis={analysis} card={card!} reputation={reputation} showAll={showAllFeatures} onToggleAll={() => setShowAllFeatures((value) => !value)} /> : null}
      {email ? (
        <EmailResult
          email={email}
          card={card!}
          reputation={reputation}
          selectedLink={selectedLink}
          onSelectLink={setSelectedLink}
        />
      ) : null}
      {!analysis && !email && card ? (
        <>
          <div className="steps">
            <div className="step">
              <div className="step-num">01</div>
              <div className="step-title">Extract</div>
              <p>
                {card.features.length} numbers from the URL string alone: host shape, path, TLD prior, brand
                position, shortener list. No DNS, no page fetch, nothing leaves the tab.
              </p>
            </div>
            <div className="step">
              <div className="step-num">02</div>
              <div className="step-title">Score</div>
              <p>
                A logistic regression trained on 527,666 URLs multiplies those numbers by exported weights. The
                contribution of each feature is exact, not an approximation.
              </p>
            </div>
            <div className="step">
              <div className="step-num">03</div>
              <div className="step-title">Corroborate</div>
              <p>
                Blocklist membership, lookalike distance and the hard URL rules raise the score only when they
                fire. Every weight is printed in the model card.
              </p>
            </div>
          </div>
        </>
      ) : null}
    </main>
  )
}

function UrlResult({
  analysis,
  card,
  reputation,
  showAll,
  onToggleAll,
}: {
  analysis: Analysis
  card: ModelCard
  reputation: ReputationSnapshot | null
  showAll: boolean
  onToggleAll: () => void
}) {
  const top = analysis.contributions.slice(0, showAll ? analysis.contributions.length : 8)
  const max = Math.max(...analysis.contributions.map((item) => Math.abs(item.logit)), 0.001)
  const firedRules = analysis.rules.filter((rule) => rule.fired)
  const tld = analysis.registrable.split('.').slice(-1)[0]
  const tldPrior = card.tld_prior.table[tld]
  const score = Math.round(analysis.risk * 100)

  return (
    <div className="stack mt-24">
      <section className="verdict verdict-enter" data-band={analysis.band}>
        <div className="verdict-top">
          <div>
            <div className="eyebrow">Combined risk</div>
            <div className="score-block">
              <span className="score">
                <AnimatedScore value={score} />
                <small>/100</small>
              </span>
              <div className="score-meta">
                <BandChip band={analysis.band} />
                <div className="tiny muted mt-8">
                  model says {formatProbability(analysis.probability)} · {firedRules.length} hard signal
                  {firedRules.length === 1 ? '' : 's'} fired
                </div>
              </div>
            </div>
          </div>
          <div className="case-meta">
            <div>case <b>{analysis.caseId}</b></div>
            <div>host <b>{analysis.host || 'unparsed'}</b></div>
            <div>domain <b>{analysis.registrable || '-'}</b></div>
            <div style={{ marginTop: 10 }}>
              <span className="stamp" data-band={analysis.band}>
                {DECISION[analysis.band]}
              </span>
            </div>
          </div>
        </div>

        <div className="target-url">{analysis.input}</div>

        <RiskRuler risk={analysis.risk} card={card} />

        <div className="stat-row">
          <Stat label="model probability" value={formatProbability(analysis.probability)} />
          <Stat label="decision threshold" value={card.threshold.toFixed(3)} note={BAND_LABEL[analysis.band] === 'Phishing' ? 'above the line' : 'below the line'} />
          <Stat
            label="blocklist"
            value={analysis.onBlocklist === null ? '-' : analysis.onBlocklist ? 'hit' : 'clear'}
            note={reputation ? `${reputation.stats('blocklist').n.toLocaleString()} domains, 1% filter` : 'snapshot not loaded'}
          />
          <Stat
            label="tld prior"
            value={tldPrior !== undefined ? `${(tldPrior * 100).toFixed(0)}%` : 'n/a'}
            note={tldPrior !== undefined ? `.${tld} phishing rate in training` : 'TLD unseen in training'}
          />
        </div>
      </section>

      <div className="grid-2">
        <div className="stack">
          <Panel
            title="Feature contributions"
            hint="log-odds, exact"
            action={
              <button className="chip" type="button" onClick={onToggleAll}>
                {showAll ? 'top 8' : `all ${analysis.contributions.length}`}
              </button>
            }
          >
            <Contributions items={top} max={max} />
            <div className="hairline" />
            <p className="tiny muted" style={{ margin: 0 }}>
              Each bar is (value − training mean) ÷ scale × weight. Positive bars push the URL toward phishing,
              negative bars pull it back. The bars add up to the log-odds behind the model probability.
            </p>
          </Panel>

          <Panel title="Extracted features" hint={`${card.features.length} values`}>
            <table className="table">
              <thead>
                <tr>
                  <th>Feature</th>
                  <th className="right">Value</th>
                  <th style={{ width: 90 }}>Weight</th>
                </tr>
              </thead>
              <tbody>
                {card.features.map((feature, index) => {
                  const value = analysis.features[feature.key] ?? 0
                  const weight = card.weights[index]
                  const scaled = Math.min(1, Math.abs(weight) / 3)
                  return (
                    <tr key={feature.key}>
                      <td>{feature.label}</td>
                      <td className="num">{formatValue(value, feature.unit)}</td>
                      <td>
                        <div className="feature-bar">
                          <span style={{ width: `${scaled * 100}%`, background: weight >= 0 ? 'var(--signal)' : 'var(--teal)' }} />
                        </div>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </Panel>
        </div>

        <div className="stack">
          <Panel title="Hard signals" hint={`${firedRules.length} of ${analysis.rules.length} fired`}>
            <SignalList rules={analysis.rules} />
          </Panel>

          <Panel title="What to do with this">
            <NextSteps analysis={analysis} />
          </Panel>
        </div>
      </div>
    </div>
  )
}

const DECISION: Record<Band, string> = {
  clear: 'no action',
  guarded: 'allow with care',
  elevated: 'review before use',
  high: 'block the domain',
}

function RiskRuler({ risk, card }: { risk: number; card: ModelCard }) {
  const position = Math.min(100, Math.max(0, risk * 100))
  const cuts = [
    { end: card.bands.guarded, color: 'var(--teal)', label: 'clear' },
    { end: card.bands.elevated, color: 'var(--steel)', label: 'low' },
    { end: card.bands.high, color: 'var(--signal)', label: 'suspicious' },
    { end: 1, color: 'var(--clay)', label: 'phishing' },
  ]
  let start = 0
  const segments = cuts.map((cut) => {
    const left = start * 100
    const width = (cut.end - start) * 100
    start = cut.end
    return { ...cut, left, width, mid: left + width / 2 }
  })
  return (
    <div className="ruler">
      {segments.map((segment) => (
        <div key={segment.label}>
          <div
            className="ruler-seg"
            style={{ left: `${segment.left}%`, width: `${segment.width}%`, background: segment.color, opacity: 0.75 }}
          />
          {segment.width > 9 ? (
            <span className="ruler-label" style={{ left: `${segment.mid}%` }}>
              {segment.label}
            </span>
          ) : null}
        </div>
      ))}
      <div className="ruler-mark" style={{ left: `${card.bands.elevated * 100}%`, top: 10, height: 12 }} />
      <span className="ruler-label now" style={{ left: `${card.bands.elevated * 100}%`, top: 0 }}>
        {card.threshold.toFixed(2)}
      </span>
      <div className="ruler-needle" style={{ left: `calc(${position}% - 1px)` }} />
    </div>
  )
}

function NextSteps({ analysis }: { analysis: Analysis }) {
  const lines: string[] = []
  if (analysis.band === 'high') {
    lines.push('Treat this as hostile. Do not open it on a machine that holds credentials or session cookies.')
  } else if (analysis.band === 'elevated') {
    lines.push('Do not use this link until you have checked it another way: type the organisation’s address yourself, or call the number on your own statement.')
  } else if (analysis.band === 'guarded') {
    lines.push('Nothing conclusive fired. That is not the same as clean: the model has a 1.9% false-positive rate at this threshold, and it does not resolve DNS.')
  } else {
    lines.push('No signal fired. If the message was unexpected, still check the sender address rather than the display name.')
  }
  if (analysis.onBlocklist) {
    lines.push('The registrable domain is in the 19 Dec blocklist snapshot. Blocking the domain is the cheapest next step.')
  }
  if (analysis.closestDomain && analysis.closestDomain.distance > 0 && analysis.closestDomain.distance <= 2) {
    lines.push(`The domain sits ${analysis.closestDomain.distance} edit${analysis.closestDomain.distance === 1 ? '' : 's'} from ${analysis.closestDomain.domain}. Compare it character by character before trusting it.`)
  }
  if (analysis.features.is_shortener === 1) {
    lines.push('The link is shortened, so the visible text says nothing about the destination. Expand it first.')
  }
  if (analysis.features.suspicious_words >= 2) {
    lines.push('Credential words in the URL usually mean a credential-harvesting page. Never type a password into a page you reached from a link.')
  }
  if (analysis.features.has_executable_ext === 1) {
    lines.push('The path points at an executable or script. Nothing legitimate arrives this way.')
  }
  return (
    <ul style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 8 }}>
      {lines.map((line) => (
        <li key={line} className="tiny dim" style={{ lineHeight: 1.6 }}>
          {line}
        </li>
      ))}
    </ul>
  )
}

function AnimatedScore({ value }: { value: number }) {
  const shown = useCountUp(value, 560, 0)
  return <>{shown}</>
}

function Hero({ card, research }: { card: ModelCard; research: ResearchData | null }) {
  const caught = research ? research.probe.phishing.flagged : 0
  const caughtTotal = research ? research.probe.phishing.n : 300
  const falseAlarms = research ? research.probe.benign.flagged : 0
  const falseTotal = research ? research.probe.benign.n : 300
  const f1 = card.metrics.logreg.domain_split.f1
  const caughtCount = useCountUp(caught, 720, 0)
  const falseCount = useCountUp(falseAlarms, 720, 0)
  const f1Count = useCountUp(f1, 720, 3)
  const featureCount = useCountUp(card.features.length, 720, 0)

  return (
    <section className="hero enter">
      <div className="hero-copy">
        <div className="hero-kicker">Live model · no server · no API key</div>
        <h1 className="hero-title">
          Phishing triage that <em>shows its work</em>.
        </h1>
        <p className="hero-lede">
          {card.features.length} URL features, a trained model and dated reputation snapshots run in this tab. Paste a
          link or a whole email and you get a score, the evidence behind it, and the exact weight of every signal.
        </p>
      </div>
      <div className="hero-figures">
        <div className="hero-figure">
          <div className="hero-figure-value is-good">
            {caughtCount}
            <span style={{ color: 'var(--faint)', fontSize: '0.55em' }}>/{caughtTotal}</span>
          </div>
          <div className="hero-figure-label">live phishing URLs caught</div>
          <div className="hero-figure-note">OpenPhish, 19 Dec · never trained on</div>
        </div>
        <div className="hero-figure">
          <div className="hero-figure-value is-warn">
            {falseCount}
            <span style={{ color: 'var(--faint)', fontSize: '0.55em' }}>/{falseTotal}</span>
          </div>
          <div className="hero-figure-label">popular domains flagged</div>
          <div className="hero-figure-note">Tranco top 300 · 1% false alarms</div>
        </div>
        <div className="hero-figure">
          <div className="hero-figure-value">{f1Count}</div>
          <div className="hero-figure-label">F1 on unseen domains</div>
          <div className="hero-figure-note">domain-disjoint split</div>
        </div>
        <div className="hero-figure">
          <div className="hero-figure-value">{featureCount}</div>
          <div className="hero-figure-label">features, exact contributions</div>
          <div className="hero-figure-note">0.10 ms per URL in the tab</div>
        </div>
      </div>
    </section>
  )
}

function formatProbability(value: number): string {
  if (value >= 0.999) return '>99.9%'
  if (value <= 0.001) return '<0.1%'
  return `${(value * 100).toFixed(1)}%`
}

function formatValue(value: number, unit: string): string {
  if (unit === 'yes/no') return value ? 'yes' : 'no'
  if (Number.isInteger(value)) return String(value)
  return value.toFixed(3)
}

function EmailResult({
  email,
  card,
  reputation,
  selectedLink,
  onSelectLink,
}: {
  email: EmailAnalysis
  card: ModelCard
  reputation: ReputationSnapshot | null
  selectedLink: string | null
  onSelectLink: (href: string) => void
}) {
  const fired = email.signals.filter((signal) => signal.fired)
  const selected = email.links.find((link) => link.href === selectedLink) ?? email.links[0]
  const score = Math.round(email.risk * 100)

  return (
    <div className="stack mt-24">
      <section className="verdict verdict-enter" data-band={email.band}>
        <div className="verdict-top">
          <div>
            <div className="eyebrow">Message risk</div>
            <div className="score-block">
              <span className="score">
                <AnimatedScore value={score} />
                <small>/100</small>
              </span>
              <div className="score-meta">
                <BandChip band={email.band} />
                <div className="tiny muted mt-8">
                  {email.links.length} link{email.links.length === 1 ? '' : 's'} scored · {fired.length} signal
                  {fired.length === 1 ? '' : 's'} fired
                </div>
              </div>
            </div>
          </div>
          <div className="case-meta">
            <div>from <b>{email.from.domain || 'unparsed'}</b></div>
            <div>reply-to <b>{email.replyTo?.domain || '-'}</b></div>
            <div>auth <b>{email.auth ? `spf ${email.auth.spf} · dkim ${email.auth.dkim} · dmarc ${email.auth.dmarc}` : 'no header'}</b></div>
            <div style={{ marginTop: 10 }}>
              <span className="stamp" data-band={email.band}>
                {DECISION[email.band]}
              </span>
            </div>
          </div>
        </div>

        <div className="target-url">
          {email.looksLikeHeaders ? email.subject || '(no subject)' : 'No headers detected - treated as body text only'}
        </div>

        <div className="stat-row">
          <Stat label="from" value={email.from.domain || '-'} note={email.from.name ? `display name "${email.from.name}"` : 'no display name'} />
          <Stat label="links" value={email.links.length} note={`worst ${((email.links[0]?.risk ?? 0) * 100).toFixed(0)}/100`} />
          <Stat label="words" value={email.words} note="body text after HTML strip" />
          <Stat label="attachments" value={email.attachments.length} note={email.attachments[0] ?? 'none named in headers'} />
        </div>
      </section>

      <div className="grid-2">
        <div className="stack">
          <Panel title="Links in the message" hint="each one scored by the URL model">
            {email.links.length === 0 ? (
              <div className="empty">
                <div className="empty-title">No links found</div>
                <p>The message may still be a reply-based lure: the signals on the right cover what it asks for.</p>
              </div>
            ) : (
              <table className="table">
                <thead>
                  <tr>
                    <th>Destination</th>
                    <th>Shown as</th>
                    <th className="right">Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {email.links.map((link) => (
                    <tr
                      key={link.href}
                      className="row-button"
                      role="button"
                      tabIndex={0}
                      aria-pressed={link.href === selected?.href}
                      aria-label={`Show evidence for ${link.href}`}
                      onClick={() => onSelectLink(link.href)}
                      onKeyDown={(event) => {
                        if (event.key === 'Enter' || event.key === ' ') {
                          event.preventDefault()
                          onSelectLink(link.href)
                        }
                      }}
                    >
                      <td className="mono wrap">{link.href}</td>
                      <td className="mono wrap tiny muted">{link.text || '-'}</td>
                      <td className="right">
                        <BandChip band={link.band} label={`${Math.round(link.risk * 100)}`} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Panel>

          {selected ? (
            <Panel title="Selected link" hint={selected.host}>
              <div className="mono tiny wrap dim">{selected.href}</div>
              <div className="hairline" />
              <Contributions
                items={selected.analysis.contributions.slice(0, 6)}
                max={Math.max(...selected.analysis.contributions.map((item) => Math.abs(item.logit)), 0.001)}
              />
            </Panel>
          ) : null}
        </div>

        <div className="stack">
          <Panel title="Content and header signals" hint={`${fired.length} fired`}>
            <SignalList rules={email.signals} />
          </Panel>
          <Panel title="How this is scored">
            <p className="tiny muted" style={{ margin: 0, lineHeight: 1.65 }}>
              The message score starts at the worst link score, then combines every signal that fired with a
              noisy-or: risk = 1 − (1 − p) · ∏(1 − w). A message with no links starts at zero and rises on header and
              content evidence alone. Every weight is printed next to the signal, and the model card lists the same
              numbers.
            </p>
            {!email.looksLikeHeaders ? (
              <div className="note mt-16">
                No headers were found, so sender, Reply-To and authentication checks could not run. Paste the raw
                message with its headers to get the full picture.
              </div>
            ) : null}
            {reputation ? (
              <p className="tiny muted mt-16" style={{ margin: 0 }}>
                Blocklist lookups use a 1% false-positive filter over {reputation.stats('blocklist').n.toLocaleString()}{' '}
                domains, so a hit is evidence, not a verdict.
              </p>
            ) : null}
          </Panel>
        </div>
      </div>
      <p className="tiny muted" style={{ margin: 0 }}>
        Scored against model built {card.built_at.slice(0, 10)}. Nothing in this message left the browser.
      </p>
    </div>
  )
}

export function bandRank(band: Band): number {
  return { clear: 0, guarded: 1, elevated: 2, high: 3 }[band]
}


