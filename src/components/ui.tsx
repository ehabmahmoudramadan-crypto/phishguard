import { useState, type ReactNode } from 'react'
import { BAND_LABEL, type Band, type Contribution, type RuleHit } from '../lib/model'

export function Panel({
  title,
  hint,
  children,
  action,
}: {
  title: string
  hint?: string
  children: ReactNode
  action?: ReactNode
}) {
  return (
    <section className="panel">
      <div className="panel-head">
        <h2 className="panel-title">{title}</h2>
        {hint ? <span className="panel-hint">{hint}</span> : null}
        {action}
      </div>
      <div className="panel-body">{children}</div>
    </section>
  )
}

export function BandChip({ band, label }: { band: Band; label?: string }) {
  return (
    <span className="band-chip" data-band={band}>
      {label ?? BAND_LABEL[band]}
    </span>
  )
}

export function Stat({
  label,
  value,
  unit,
  note,
}: {
  label: string
  value: string | number
  unit?: string
  note?: string
}) {
  return (
    <div className="stat">
      <div className="stat-label">{label}</div>
      <div className="stat-value">
        {value}
        {unit ? <small>{unit}</small> : null}
      </div>
      {note ? <div className="kpi-note">{note}</div> : null}
    </div>
  )
}

export function SignalList({ rules, collapse = true }: { rules: RuleHit[]; collapse?: boolean }) {
  const [expanded, setExpanded] = useState(false)
  const ordered = [...rules].sort((a, b) => Number(b.fired) - Number(a.fired) || b.weight - a.weight)
  const quiet = ordered.filter((rule) => !rule.fired)
  const shown = collapse && !expanded ? ordered.filter((rule) => rule.fired) : ordered
  return (
    <div>
      {shown.length === 0 ? (
        <p className="tiny muted" style={{ margin: 0 }}>
          Nothing fired. The score comes from the model alone.
        </p>
      ) : null}
      {shown.map((rule) => (
        <div
          key={rule.id}
          className="signal"
          data-fired={rule.fired}
          data-weight={rule.weight >= 0.4 ? 'high' : 'normal'}
        >
          <span className="signal-icon" aria-hidden="true">
            {rule.fired ? '!' : '-'}
          </span>
          <div>
            <div className="signal-label">
              {rule.label}
              {rule.fired ? <span className="muted tiny"> · fired</span> : null}
            </div>
            <div className="signal-detail">{rule.detail}</div>
          </div>
          <span className="signal-weight">w {rule.weight.toFixed(2)}</span>
        </div>
      ))}
      {collapse && quiet.length > 0 ? (
        <button className="link-button" type="button" onClick={() => setExpanded((value) => !value)}>
          {expanded ? 'hide the checks that passed' : `${quiet.length} checks passed · show them`}
        </button>
      ) : null}
    </div>
  )
}

export function Contributions({ items, max }: { items: Contribution[]; max: number }) {
  return (
    <div className="contrib">
      {items.map((item) => {
        const width = Math.min(50, (Math.abs(item.logit) / max) * 50)
        return (
          <div className="contrib-row" key={item.key}>
            <span className="contrib-label" title={`${item.label} = ${formatFeature(item.value, item.unit)}`}>
              {item.label}
              <em>{formatFeature(item.value, item.unit)}</em>
            </span>
            <div className="contrib-track">
              <span
                className={`contrib-bar ${item.direction}`}
                style={{ width: `${width}%` }}
                aria-hidden="true"
              />
            </div>
            <span className="contrib-value">
              {item.logit >= 0 ? '+' : ''}
              {item.logit.toFixed(2)}
            </span>
          </div>
        )
      })}
    </div>
  )
}

export function formatFeature(value: number, unit: string): string {
  if (unit === 'yes/no') return value ? 'yes' : 'no'
  if (Number.isInteger(value)) return String(value)
  return value.toFixed(2)
}

export function SkeletonRows({ rows = 4 }: { rows?: number }) {
  return (
    <div className="stack" aria-busy="true" aria-live="polite">
      {Array.from({ length: rows }).map((_, index) => (
        <div className="skeleton" key={index} style={{ width: `${92 - index * 9}%` }} />
      ))}
    </div>
  )
}
