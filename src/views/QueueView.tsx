import { useEffect, useState } from 'react'
import type { ModelCard } from '../lib/model'
import { analyseUrl } from '../lib/model'
import type { ReputationSnapshot } from '../lib/reputation'
import type { QueueData } from '../App'
import { BandChip, Panel, SkeletonRows } from '../components/ui'

interface Scored {
  id: string
  url: string
  source: string
  label: string
  risk: number
  band: 'clear' | 'guarded' | 'elevated' | 'high'
}

export default function QueueView({
  queue,
  card,
  reputation,
  onOpen,
}: {
  queue: QueueData | null
  card: ModelCard | null
  reputation: ReputationSnapshot | null
  onOpen: (url: string) => void
}) {
  const [scored, setScored] = useState<Scored[]>([])
  const [busy, setBusy] = useState(true)

  useEffect(() => {
    if (!queue || !card) return
    let cancelled = false
    setBusy(true)
    ;(async () => {
      const rows: Scored[] = []
      for (const item of queue.cases) {
        const analysis = await analyseUrl(item.url, card, reputation)
        rows.push({
          id: item.id,
          url: item.url,
          source: item.source,
          label: item.label,
          risk: analysis.risk,
          band: analysis.band,
        })
      }
      if (!cancelled) {
        rows.sort((a, b) => b.risk - a.risk)
        setScored(rows)
        setBusy(false)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [queue, card, reputation])

  return (
    <main className="page">
      <div className="page-head">
        <div className="eyebrow">Queue</div>
        <h1 className="page-title">Sample case queue</h1>
        <p className="page-lede">
          {queue ? queue.note : 'Loading the queue.'}
        </p>
      </div>

      <Panel
        title="Cases"
        hint={queue ? `${queue.cases.length} rows, sorted by risk` : 'loading'}
      >
        {busy || !queue ? (
          <SkeletonRows rows={6} />
        ) : (
          <table className="table">
            <thead>
              <tr>
                <th>Case</th>
                <th>URL</th>
                <th>Source</th>
                <th>Label</th>
                <th className="right">Risk</th>
              </tr>
            </thead>
            <tbody>
              {scored.map((row) => (
                <tr
                  key={row.id}
                  className="row-button"
                  role="button"
                  tabIndex={0}
                  aria-label={`Open ${row.url} in the analyzer`}
                  onClick={() => onOpen(row.url)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      onOpen(row.url)
                    }
                  }}
                  title="Open in the analyzer"
                >
                  <td className="mono nowrap">{row.id}</td>
                  <td className="mono wrap">{row.url}</td>
                  <td className="tiny muted nowrap">{row.source}</td>
                  <td className="tiny muted nowrap">{row.label}</td>
                  <td className="right">
                    <BandChip band={row.band} label={`${Math.round(row.risk * 100)}`} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Panel>

      <p className="tiny muted mt-16" style={{ margin: 0 }}>
        Labels come from the source that published each URL, not from this tool: the OpenPhish feed lists live
        phishing, Tranco lists popular domains. The three constructed rows are marked as such. Clicking a row opens
        it in the analyzer with the full feature breakdown.
      </p>
    </main>
  )
}
