import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ModelCard } from './lib/model'
import { loadReputation, type ReputationSnapshot } from './lib/reputation'
import AnalyzeView from './views/AnalyzeView'
import QueueView from './views/QueueView'
import ResearchView, { type ResearchData } from './views/ResearchView'
import ModelCardView from './views/ModelCardView'
import SourcesView from './views/SourcesView'

export interface QueueCase {
  id: string
  url: string
  source: string
  label: string
}

export interface QueueData {
  built_at: string
  note: string
  cases: QueueCase[]
}

export type View = 'analyze' | 'queue' | 'research' | 'model' | 'sources'

const NAV: { id: View; label: string; icon: JSX.Element }[] = [
  {
    id: 'analyze',
    label: 'Analyze',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3">
        <circle cx="7" cy="7" r="4.4" />
        <path d="M10.3 10.3 14 14" />
      </svg>
    ),
  },
  {
    id: 'queue',
    label: 'Case queue',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3">
        <path d="M2 4h12M2 8h12M2 12h8" />
      </svg>
    ),
  },
  {
    id: 'research',
    label: 'Research',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3">
        <path d="M2 13V7M6 13V3M10 13V9M14 13V5" />
      </svg>
    ),
  },
  {
    id: 'model',
    label: 'Model card',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3">
        <rect x="2.5" y="2.5" width="11" height="11" rx="1.5" />
        <path d="M5.5 6h5M5.5 9h5M5.5 11.5h3" />
      </svg>
    ),
  },
  {
    id: 'sources',
    label: 'Sources',
    icon: (
      <svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3">
        <path d="M3 2.5h7l3 3v8H3z" />
        <path d="M10 2.5v3h3" />
      </svg>
    ),
  },
]

function readHash(): View {
  const value = window.location.hash.replace(/^#\/?/, '')
  return (['analyze', 'queue', 'research', 'model', 'sources'] as View[]).includes(value as View)
    ? (value as View)
    : 'analyze'
}

export default function App() {
  const base = import.meta.env.BASE_URL
  const [card, setCard] = useState<ModelCard | null>(null)
  const [reputation, setReputation] = useState<ReputationSnapshot | null>(null)
  const [repError, setRepError] = useState<string | null>(null)
  const [research, setResearch] = useState<ResearchData | null>(null)
  const [queue, setQueue] = useState<QueueData | null>(null)
  const [bootError, setBootError] = useState<string | null>(null)
  const [view, setView] = useState<View>(readHash())
  const [preset, setPreset] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    fetch(`${base}model/model.json`)
      .then((response) => {
        if (!response.ok) throw new Error(`model.json returned ${response.status}`)
        return response.json()
      })
      .then((data: ModelCard) => {
        if (!cancelled) setCard(data)
      })
      .catch((error: Error) => {
        if (!cancelled) setBootError(error.message)
      })

    loadReputation(base)
      .then((snapshot) => {
        if (!cancelled) setReputation(snapshot)
      })
      .catch((error: Error) => {
        if (!cancelled) setRepError(error.message)
      })

    fetch(`${base}model/research.json`)
      .then((response) => (response.ok ? response.json() : Promise.reject(new Error(String(response.status)))))
      .then((data: ResearchData) => {
        if (!cancelled) setResearch(data)
      })
      .catch(() => undefined)

    fetch(`${base}model/queue.json`)
      .then((response) => (response.ok ? response.json() : Promise.reject(new Error(String(response.status)))))
      .then((data: QueueData) => {
        if (!cancelled) setQueue(data)
      })
      .catch(() => undefined)

    return () => {
      cancelled = true
    }
  }, [base])

  useEffect(() => {
    const onHash = () => setView(readHash())
    window.addEventListener('hashchange', onHash)
    return () => window.removeEventListener('hashchange', onHash)
  }, [])

  const go = useCallback((next: View) => {
    window.location.hash = `#/${next}`
    setView(next)
  }, [])

  const openCase = useCallback(
    (url: string) => {
      setPreset(url)
      go('analyze')
    },
    [go],
  )

  const repStatus = useMemo(() => {
    if (reputation) return { tone: 'ok' as const, text: `snapshot ${reputation.sizeKb} KB` }
    if (repError) return { tone: 'bad' as const, text: 'snapshot unavailable' }
    return { tone: 'pending' as const, text: 'loading snapshot' }
  }, [reputation, repError])

  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to the analysis
      </a>
      <aside className="rail">
        <div className="brand">
          <div className="brand-mark">
            <span className="brand-glyph" aria-hidden="true">
              <svg width="14" height="14" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.3">
                <path d="M8 1.6 13.5 3.6v4.2c0 3-2.2 5.4-5.5 6.6-3.3-1.2-5.5-3.6-5.5-6.6V3.6L8 1.6Z" />
                <path d="M5.6 7.8 7.4 9.6 10.6 6" stroke="#58a79a" />
              </svg>
            </span>
            <span className="brand-name">
              Phish<span>Guard</span>
            </span>
          </div>
          <div className="brand-sub">phishing triage console</div>
        </div>

        <nav className="nav" aria-label="Sections">
          {NAV.map((item) => (
            <button
              key={item.id}
              className="nav-item"
              aria-current={view === item.id ? 'page' : undefined}
              onClick={() => go(item.id)}
              type="button"
            >
              {item.icon}
              {item.label}
              {item.id === 'queue' && queue ? <span className="nav-count">{queue.cases.length}</span> : null}
            </button>
          ))}
        </nav>

        <div className="rail-foot">
          <div>
            model <b>logreg v1</b>
          </div>
          <div>
            {card ? `${card.features.length} features` : 'loading model'}
          </div>
          <div>{card ? `built ${card.built_at.slice(0, 10)}` : ''}</div>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <span className="topbar-title">
            {card
              ? `${card.shipped_model} · ${card.features.length} features · f1 ${card.metrics.logreg.domain_split.f1.toFixed(3)} · trained ${card.built_at.slice(0, 10)}`
              : 'loading model'}
          </span>
          <span className="topbar-spacer" />
          <span className="model-chip">
            <span className={`dot ${repStatus.tone === 'ok' ? '' : repStatus.tone}`} />
            reputation {repStatus.text}
          </span>
          <span className="model-chip">
            {card ? `threshold ${card.threshold.toFixed(3)}` : 'threshold -'}
          </span>
        </header>

        {bootError ? (
          <main className="page">
            <div className="panel">
              <div className="panel-body">
                <h1 className="page-title">The model file did not load</h1>
                <p className="page-lede">
                  {bootError}. The page reads its model from <code className="mono">model/model.json</code> in the
                  same directory; if that file is missing the site was published without its artifacts.
                </p>
              </div>
            </div>
          </main>
        ) : view === 'analyze' ? (
          <AnalyzeView
            card={card}
            reputation={reputation}
            repError={repError}
            preset={preset}
            research={research}
          />
        ) : view === 'queue' ? (
          <QueueView queue={queue} card={card} reputation={reputation} onOpen={openCase} />
        ) : view === 'research' ? (
          <ResearchView research={research} card={card} />
        ) : view === 'model' ? (
          <ModelCardView card={card} />
        ) : (
          <SourcesView research={research} card={card} reputation={reputation} />
        )}

        <footer className="footer">
          <span>PhishGuard AI · client-side model, no backend</span>
          <span>
            {card ? `model built ${card.built_at.replace('T', ' ').replace('Z', ' UTC')}` : ''}
          </span>
          <span>
            <a href="https://github.com/ehabmahmoudramadan-crypto/phishguard" target="_blank" rel="noreferrer">
              source
            </a>
          </span>
          <span>
            <a href="https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset" target="_blank" rel="noreferrer">
              dataset
            </a>
          </span>
        </footer>
      </div>
    </div>
  )
}
