import type { ModelCard } from '../lib/model'
import { Panel, SkeletonRows } from '../components/ui'

export default function ModelCardView({ card }: { card: ModelCard | null }) {
  if (!card) {
    return (
      <main className="page">
        <div className="page-head">
          <div className="eyebrow">Model</div>
          <h1 className="page-title">Model card</h1>
        </div>
        <Panel title="Loading">
          <SkeletonRows rows={5} />
        </Panel>
      </main>
    )
  }

  const ranked = card.features
    .map((feature, index) => ({
      ...feature,
      weight: card.weights[index],
      mean: card.scaler.mean[index],
      scale: card.scaler.scale[index],
    }))
    .sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight))

  return (
    <main className="page">
      <div className="page-head">
        <div className="eyebrow">Model card</div>
        <h1 className="page-title">{card.shipped_model === 'logreg' ? 'Logistic regression' : card.shipped_model} · {card.features.length} features</h1>
        <p className="page-lede">{card.why_shipped}</p>
      </div>

      <div className="kpi-grid">
        <div className="kpi">
          <div className="kpi-label">decision threshold</div>
          <div className="kpi-value">{card.threshold.toFixed(3)}</div>
          <div className="kpi-note">validation FPR ≤ 2%</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">validation recall</div>
          <div className="kpi-value">{(card.threshold_selection.validation_recall * 100).toFixed(1)}%</div>
          <div className="kpi-note">{(card.threshold_selection.validation_fpr * 100).toFixed(2)}% false positives</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">test rows</div>
          <div className="kpi-value">{card.test_set.n.toLocaleString()}</div>
          <div className="kpi-note">{card.test_set.domains.toLocaleString()} unseen domains</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">built</div>
          <div className="kpi-value" style={{ fontSize: 16 }}>{card.built_at.replace('T', ' ').replace('Z', '')}</div>
          <div className="kpi-note">exported from research/train.py</div>
        </div>
      </div>

      <div className="stack mt-24">
        <Panel title="How a score is produced" hint="three steps, all in the browser">
          <ol className="tiny dim" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.8 }}>
            <li>
              <b>Model probability.</b> Each feature is standardised with the exported training mean and scale,
              multiplied by its weight, summed with the bias and pushed through a sigmoid.
            </li>
            <li>
              <b>Hard signals.</b> Blocklist hit, lookalike distance, IP host, punycode, embedded credentials,
              executable path, credential words, shortener. Each has a fixed weight listed below the verdict.
            </li>
            <li>
              <b>Combination.</b> risk = 1 − (1 − p) · ∏(1 − w) over the signals that fired, then cut into bands at{' '}
              {card.bands.guarded.toFixed(3)} (low), {card.bands.elevated.toFixed(3)} (suspicious) and{' '}
              {card.bands.high.toFixed(3)} (phishing).
            </li>
          </ol>
        </Panel>

        <Panel title="Features and weights" hint="sorted by absolute weight">
          <table className="table">
            <thead>
              <tr>
                <th>Feature</th>
                <th>Key</th>
                <th className="right">Weight</th>
                <th className="right">Train mean</th>
                <th className="right">Scale</th>
              </tr>
            </thead>
            <tbody>
              {ranked.map((feature) => (
                <tr key={feature.key}>
                  <td>
                    {feature.label}
                    <span className="tiny muted"> · {feature.unit}</span>
                  </td>
                  <td className="mono tiny muted">{feature.key}</td>
                  <td className="num" style={{ color: feature.weight >= 0 ? 'var(--signal)' : 'var(--teal)' }}>
                    {feature.weight >= 0 ? '+' : ''}
                    {feature.weight.toFixed(3)}
                  </td>
                  <td className="num muted">{feature.mean.toFixed(2)}</td>
                  <td className="num muted">{feature.scale.toFixed(2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Panel>

        <Panel title="Limits" hint="read before trusting a score">
          <ul className="tiny dim" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.8 }}>
            <li>
              The model sees the URL string and nothing else. It cannot resolve DNS, read the page, check
              certificate history or ask when the domain was registered, which are the strongest signals a
              production detector has.
            </li>
            <li>
              Training labels are not hand-audited: phishing rows come from a blocklist snapshot and a research
              dataset, benign rows from a popularity list. A wrong label in either direction is a wrong label here.
            </li>
            <li>
              At the shipped threshold the model still flags about 2% of held-out benign domains. That is why the
              interface shows evidence instead of a verdict, and why the blocklist row can disagree with the score.
            </li>
            <li>
              The TLD prior is learned from the training split. Rare TLDs are smoothed toward the global rate, so an
              unfamiliar TLD lands near 0.5 rather than looking either safe or guilty.
            </li>
            <li>
              URLs on popular shared hosts (a page on a cloud bucket, a form on a free host) inherit that host's
              benign reputation in the popular-domain check. The path still has to carry the evidence.
            </li>
          </ul>
        </Panel>
      </div>
    </main>
  )
}
