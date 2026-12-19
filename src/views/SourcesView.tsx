import type { ModelCard } from '../lib/model'
import type { ReputationSnapshot } from '../lib/reputation'
import type { ResearchData } from './ResearchView'
import { Panel, SkeletonRows } from '../components/ui'

const LABELS: Record<string, { title: string; what: string }> = {
  phiusiil: {
    title: 'PhiUSIIL Phishing URL Dataset',
    what: '235,795 labelled URLs used as the academic benchmark and as one half of the field mix.',
  },
  phishing_army: {
    title: 'phishing.army blocklist',
    what: 'Community blocklist snapshot, deduplicated to 108,427 registrable domains. Feeds both the training mix and the browser Bloom filter.',
  },
  tranco: {
    title: 'Tranco popularity list',
    what: 'Popular domains, used for benign training rows and for the top-50,000 Bloom filter behind the "well-known domain" check.',
  },
  openphish: {
    title: 'OpenPhish feed',
    what: '300 live phishing URLs captured on 19 Dec 2026. Held out of training entirely and used only as the probe.',
  },
}

export default function SourcesView({
  research,
  card,
  reputation,
}: {
  research: ResearchData | null
  card: ModelCard | null
  reputation: ReputationSnapshot | null
}) {
  if (!research || !card) {
    return (
      <main className="page">
        <div className="page-head">
          <div className="eyebrow">Provenance</div>
          <h1 className="page-title">Sources</h1>
        </div>
        <Panel title="Loading">
          <SkeletonRows rows={4} />
        </Panel>
      </main>
    )
  }

  const sources = Object.entries(research.sources)

  return (
    <main className="page">
      <div className="page-head">
        <div className="eyebrow">Provenance</div>
        <h1 className="page-title">Where every number comes from</h1>
        <p className="page-lede">
          This page is a static site. There is no API behind it and no server holding a model. The files it loads
          are the same artifacts the research scripts produced, and each one is listed here with the source it was
          built from.
        </p>
      </div>

      <div className="stack">
        <Panel title="Data" hint={`${sources.length} sources`}>
          {sources.map(([key, source]) => (
            <div className="source-item" key={key}>
              <div>
                <div className="source-name">{LABELS[key]?.title ?? key}</div>
                <div className="tiny muted mt-8" style={{ maxWidth: '80ch' }}>
                  {LABELS[key]?.what}
                </div>
                <div className="source-url mt-8">{source.url}</div>
              </div>
              <div className="right tiny muted mono">
                {source.rows ? <div>{source.rows.toLocaleString()} rows</div> : null}
                {source.fetched ? <div>fetched {source.fetched}</div> : null}
                {source.list_created ? <div>list {source.list_created}</div> : null}
                {source.sha256 ? <div title={source.sha256}>{source.sha256.slice(0, 12)}…</div> : null}
              </div>
            </div>
          ))}
        </Panel>

        <Panel title="Reputation snapshots" hint={reputation ? `${reputation.sizeKb} KB, loaded in this tab` : 'not loaded'}>
          {reputation ? (
            <table className="table">
              <thead>
                <tr>
                  <th>Filter</th>
                  <th className="right">Domains</th>
                  <th className="right">False-positive rate</th>
                  <th>Source</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>blocklist</td>
                  <td className="num">{reputation.stats('blocklist').n.toLocaleString()}</td>
                  <td className="num">{(reputation.stats('blocklist').fpr * 100).toFixed(1)}%</td>
                  <td className="tiny muted">{reputation.stats('blocklist').source}</td>
                </tr>
                <tr>
                  <td>popular</td>
                  <td className="num">{reputation.stats('popular').n.toLocaleString()}</td>
                  <td className="num">{(reputation.stats('popular').fpr * 100).toFixed(1)}%</td>
                  <td className="tiny muted">{reputation.stats('popular').source}</td>
                </tr>
              </tbody>
            </table>
          ) : (
            <p className="tiny muted" style={{ margin: 0 }}>
              The snapshot is fetched when the page opens and kept out of the main bundle so the analyzer paints
              first. Until it lands, the analyzer scores URLs and marks the blocklist row as "not loaded" rather
              than guessing.
            </p>
          )}
        </Panel>

        <Panel title="What is real, and what is not" hint="plain language">
          <ul className="tiny dim" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.85 }}>
            <li>
              <b>Real:</b> the model. Trained offline, exported as weights, and evaluated in this tab on every
              keystroke against {card.test_set.n.toLocaleString()} held-out URLs ({card.test_set.domains.toLocaleString()}{' '}
              unseen domains). The browser feature extractor is checked against the Python implementation by a
              parity test.
            </li>
            <li>
              <b>Real:</b> the blocklist and popular-domain lookups, run against Bloom filters built from the dated
              snapshots above. A hit can be a false positive at the stated rate; a miss on the blocklist means the
              snapshot does not contain the domain, not that the domain is safe.
            </li>
            <li>
              <b>Real:</b> the comparison numbers. Each model was fit in the research scripts and scored on a
              registrable-domain-disjoint split. Nothing is simulated or re-typed by hand.
            </li>
            <li>
              <b>Not real:</b> there is no server. Nothing here calls an API, runs a database, or stores your
              input. The FastAPI-style deployment you would need for team use is out of scope for a static demo,
              and the README says what that would take.
            </li>
            <li>
              <b>Not real:</b> live threat intelligence. The snapshots are frozen on 19 Dec 2026. A production
              detector would refresh them continuously, add DNS and certificate age, and sandbox the page.
            </li>
          </ul>
        </Panel>
      </div>
    </main>
  )
}
