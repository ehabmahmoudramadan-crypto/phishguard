import { useState } from 'react'
import type { ModelCard, ModelMetrics, OperatingPoint } from '../lib/model'
import { Panel, SkeletonRows } from '../components/ui'
import { useCountUp } from '../lib/motion'

export interface DatasetBlock {
  label: string
  name: string
  rows: number
  metrics: Record<string, ModelMetrics>
  note: string
}

export interface ResearchData {
  set_a: DatasetBlock
  set_b: DatasetBlock
  probe: {
    phishing: { n: number; flagged: number; rate: number; median_score: number }
    benign: { n: number; flagged: number; rate: number; median_score: number }
    threshold: number
    built_at: string
  }
  shap: { feature: string; mean_abs_shap: number }[]
  sources: Record<string, { url: string; sha256?: string; rows?: number; fetched?: string; list_created?: string }>
}

const MODEL_ORDER = ['logreg', 'xgb', 'rf', 'mlp']
const MODEL_NAME: Record<string, string> = {
  logreg: 'Logistic regression',
  xgb: 'XGBoost',
  rf: 'Random forest',
  mlp: 'Neural net (32-16)',
}

export default function ResearchView({
  research,
  card,
}: {
  research: ResearchData | null
  card: ModelCard | null
}) {
  const [set, setSet] = useState<'set_a' | 'set_b'>('set_b')

  if (!research || !card) {
    return (
      <main className="page">
        <div className="page-head">
          <div className="eyebrow">Research</div>
          <h1 className="page-title">Model comparison</h1>
        </div>
        <Panel title="Loading results">
          <SkeletonRows rows={6} />
        </Panel>
      </main>
    )
  }

  const block = research[set]
  const shipped = block.metrics.logreg.domain_split
  const best = MODEL_ORDER.reduce(
    (winner, key) => (block.metrics[key].domain_split.f1 > block.metrics[winner].domain_split.f1 ? key : winner),
    'logreg',
  )

  return (
    <main className="page">
      <div className="page-head">
        <div className="eyebrow">Research</div>
        <h1 className="page-title">Four models, two datasets, one live probe</h1>
        <p className="page-lede">
          The same {card.features.length} URL features feed all four learners. Everything below was measured on
          URLs whose registrable domains never appeared in training, so the numbers describe unseen domains rather
          than memorised hosts.
        </p>
      </div>

      <div className="kpi-grid">
        <div className="kpi">
          <div className="kpi-label">shipped model F1</div>
          <div className="kpi-value">
            <Figure value={shipped.f1} decimals={3} />
          </div>
          <div className="kpi-note">logistic regression, field mix, domain split</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">best model F1</div>
          <div className="kpi-value">
            <Figure value={block.metrics[best].domain_split.f1} decimals={3} />
          </div>
          <div className="kpi-note">{MODEL_NAME[best]} on the same split</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">live phishing caught</div>
          <div className="kpi-value">
            <Figure value={research.probe.phishing.rate * 100} decimals={0} suffix="%" />
          </div>
          <div className="kpi-note">
            {research.probe.phishing.flagged} of {research.probe.phishing.n} OpenPhish URLs, 19 Dec
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">live popular flagged</div>
          <div className="kpi-value">
            <Figure value={research.probe.benign.rate * 100} decimals={0} suffix="%" />
          </div>
          <div className="kpi-note">
            {research.probe.benign.flagged} of {research.probe.benign.n} Tranco top-300 domains
          </div>
        </div>
      </div>

      <div className="tabs mt-24" role="tablist">
        <button
          className="tab"
          role="tab"
          aria-selected={set === 'set_b'}
          onClick={() => setSet('set_b')}
        >
          Field mix
        </button>
        <button
          className="tab"
          role="tab"
          aria-selected={set === 'set_a'}
          onClick={() => setSet('set_a')}
        >
          Academic benchmark
        </button>
      </div>

      <div className="stack enter" key={set}>
        <Panel title={block.name} hint={`${block.rows.toLocaleString()} URLs`}>
          <p className="tiny muted" style={{ marginTop: 0, lineHeight: 1.65 }}>
            {block.note}
          </p>
          <table className="table">
            <thead>
              <tr>
                <th>Model</th>
                <th className="right">F1</th>
                <th className="right">Precision</th>
                <th className="right">Recall</th>
                <th className="right">FPR</th>
                <th className="right">ROC AUC</th>
                <th className="right">Random-split F1</th>
                <th className="right">Fit</th>
                <th className="right">Per URL</th>
              </tr>
            </thead>
            <tbody>
              {MODEL_ORDER.map((key) => {
                const m = block.metrics[key]
                const d = m.domain_split
                return (
                  <tr key={key}>
                    <td>
                      {MODEL_NAME[key]}
                      {key === card.shipped_model ? <span className="tiny" style={{ color: 'var(--signal)' }}> · shipped</span> : null}
                      {key === best ? <span className="tiny muted"> · best</span> : null}
                    </td>
                    <td className="num">{d.f1.toFixed(3)}</td>
                    <td className="num">{d.precision.toFixed(3)}</td>
                    <td className="num">{d.recall.toFixed(3)}</td>
                    <td className="num">{(d.false_positive_rate * 100).toFixed(2)}%</td>
                    <td className="num">{d.roc_auc.toFixed(3)}</td>
                    <td className="num muted">{m.random_split.f1.toFixed(3)}</td>
                    <td className="num muted">{m.fit_seconds}s</td>
                    <td className="num muted">{m.single_url_ms.toFixed(2)}ms</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          <p className="tiny muted mt-16" style={{ marginBottom: 0, lineHeight: 1.65 }}>
            Every figure in the table uses the 0.50 cut; the shipped threshold is{' '}
            {card.threshold.toFixed(3)} and its validation numbers are on the model card. The random-split column
            is the control: those test rows share domains with training, so it measures partly-seen hosts. Here it
            moves the shipped model by {(
              block.metrics.logreg.random_split.f1 - block.metrics.logreg.domain_split.f1
            ).toFixed(3)} F1, which is small enough to say this model is not memorising domains, and the domain-split
            column is still the one quoted because it is the only one that answers "unseen domain". Training rows
            per model: {block.metrics.logreg.fit_rows.toLocaleString()} (a balanced sample of the training split,
            capped for a single-core research box).
          </p>
        </Panel>

        <Panel title="Operating curve" hint="false alarms against recall">
          <OperatingChart points={card.operating_curve} threshold={card.threshold} />
          <div className="legend">
            <span className="legend-item">
              <span className="legend-swatch solid" /> validation recall
            </span>
            <span className="legend-item">
              <span className="legend-swatch dashed" /> validation false-positive rate
            </span>
            <span className="legend-item">
              <span className="legend-swatch" style={{ background: 'var(--ink-dim)', height: 1 }} /> shipped threshold
            </span>
          </div>
          <p className="tiny muted mt-16" style={{ marginBottom: 0, lineHeight: 1.65 }}>
            The threshold is not 0.5. It is the lowest score that keeps the validation false-positive rate at or
            under 2%, because a false alarm costs an analyst a review while the tool never blocks anything on its
            own. At {card.threshold.toFixed(3)} the validation split gives{' '}
            {(card.threshold_selection.validation_recall * 100).toFixed(1)}% recall and{' '}
            {(card.threshold_selection.validation_fpr * 100).toFixed(2)}% false positives over{' '}
            {card.threshold_selection.validation_rows.toLocaleString()} held-out rows.
          </p>
        </Panel>

        <Panel title="What the tree ensemble leaned on" hint="mean |SHAP|, XGBoost TreeSHAP">
          <ShapChart rows={research.shap.slice(0, 12)} />
          <p className="tiny muted mt-16" style={{ marginBottom: 0, lineHeight: 1.65 }}>
            These are exact TreeSHAP values from XGBoost's own <span className="mono">pred_contribs</span> over 5,000
            held-out rows, averaged by absolute value. The shipped linear model uses the same features; its
            per-feature contributions are exact by construction, which is why it was chosen over the tree ensemble
            for the interactive screen.
          </p>
        </Panel>
      </div>
    </main>
  )
}

function Figure({ value, decimals = 0, suffix = '' }: { value: number; decimals?: number; suffix?: string }) {
  const shown = useCountUp(value, 700, decimals)
  return (
    <>
      {shown}
      {suffix}
    </>
  )
}

function OperatingChart({ points, threshold }: { points: OperatingPoint[]; threshold: number }) {
  const width = 720
  const height = 230
  const pad = { left: 44, right: 16, top: 12, bottom: 28 }
  const x = (value: number) => pad.left + (value / 1) * (width - pad.left - pad.right)
  const y = (value: number) => pad.top + (1 - value) * (height - pad.top - pad.bottom)
  const line = (key: 'val_recall' | 'val_fpr') =>
    points
      .slice()
      .sort((a, b) => a.threshold - b.threshold)
      .map((point, index) => `${index === 0 ? 'M' : 'L'}${x(point.threshold).toFixed(1)},${y(point[key]).toFixed(1)}`)
      .join(' ')

  return (
    <div className="chart-wrap">
      <svg className="chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Recall and false-positive rate by threshold">
        {[0, 0.25, 0.5, 0.75, 1].map((tick) => (
          <g key={tick}>
            <line className="grid-line" x1={pad.left} x2={width - pad.right} y1={y(tick)} y2={y(tick)} />
            <text x={pad.left - 8} y={y(tick) + 3} textAnchor="end">
              {Math.round(tick * 100)}%
            </text>
          </g>
        ))}
        {[0.1, 0.3, 0.5, 0.7, 0.9].map((tick) => (
          <text key={tick} x={x(tick)} y={height - 8} textAnchor="middle">
            {tick.toFixed(1)}
          </text>
        ))}
        <line className="axis-line" x1={pad.left} x2={width - pad.right} y1={y(0)} y2={y(0)} />
        <line className="marker" x1={x(threshold)} x2={x(threshold)} y1={pad.top} y2={y(0)} />
        <path className="series-val" d={line('val_recall')} />
        <path className="series-probe" d={line('val_fpr')} />
        {points.map((point) => (
          <circle key={point.threshold} className="dot-signal" cx={x(point.threshold)} cy={y(point.val_recall)} r={2.6} />
        ))}
        {points.map((point) => (
          <circle key={`f${point.threshold}`} className="dot-teal" cx={x(point.threshold)} cy={y(point.val_fpr)} r={2.6} />
        ))}
        <text x={x(threshold) + 6} y={pad.top + 10} fill="var(--ink-dim)">
          {threshold.toFixed(3)}
        </text>
      </svg>
    </div>
  )
}

function ShapChart({ rows }: { rows: { feature: string; mean_abs_shap: number }[] }) {
  const width = 720
  const rowHeight = 22
  const height = rows.length * rowHeight + 12
  const labelWidth = 190
  const max = Math.max(...rows.map((row) => row.mean_abs_shap), 0.001)
  return (
    <svg className="chart" viewBox={`0 0 ${width} ${height}`} role="img" aria-label="Mean absolute SHAP value by feature">
      {rows.map((row, index) => {
        const barWidth = (row.mean_abs_shap / max) * (width - labelWidth - 70)
        return (
          <g key={row.feature} transform={`translate(0, ${index * rowHeight + 10})`}>
            <text x={0} y={9} fill="var(--ink-dim)" style={{ fontSize: 11 }}>
              {row.feature.replace(/_/g, ' ')}
            </text>
            <rect className="bar-shap" x={labelWidth} y={0} width={Math.max(2, barWidth)} height={12} rx={1} />
            <text x={labelWidth + barWidth + 8} y={10}>
              {row.mean_abs_shap.toFixed(2)}
            </text>
          </g>
        )
      })}
    </svg>
  )
}
