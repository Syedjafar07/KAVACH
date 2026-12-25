import { SEV, EFFECT } from '../lib.js'

export function SevBadge({ level }) {
  const s = SEV[level] || SEV.LOW
  return (
    <span className="inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-bold tracking-wide"
      style={{ color: s.color, background: `color-mix(in srgb, ${s.color} 15%, transparent)`, border: `1px solid color-mix(in srgb, ${s.color} 40%, transparent)` }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.color }} />
      {s.label.toUpperCase()}
    </span>
  )
}

export function EffectTag({ effect }) {
  const e = EFFECT[effect] || EFFECT.recorded
  return (
    <span title={e.tip} className="mono rounded px-1.5 py-px text-[10px] font-bold tracking-wider"
      style={{ color: e.color, border: `1px solid color-mix(in srgb, ${e.color} 50%, transparent)` }}>
      {e.label}
    </span>
  )
}

export function Chip({ children, color = 'var(--ink2)' }) {
  return (
    <span className="rounded-md px-2 py-0.5 text-xs font-semibold"
      style={{ color, background: `color-mix(in srgb, ${color} 14%, transparent)` }}>
      {children}
    </span>
  )
}

export function Dot({ on, color = 'var(--good)' }) {
  return <span className={`inline-block h-2 w-2 rounded-full ${on ? 'pulse' : ''}`}
    style={{ background: on ? color : 'var(--ink3)', '--ring-c': color }} />
}

export function Gauge({ score, level, size = 96 }) {
  const r = 38, c = 2 * Math.PI * r
  const color = (SEV[level] || SEV.LOW).color
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg viewBox="0 0 100 100" width={size} height={size} className="-rotate-90">
        <circle cx="50" cy="50" r={r} fill="none" stroke="var(--line)" strokeWidth="8" />
        <circle cx="50" cy="50" r={r} fill="none" stroke={color} strokeWidth="8" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - Math.min(score, 100) / 100)}
          style={{ transition: 'stroke-dashoffset 0.9s cubic-bezier(0.2, 0.8, 0.2, 1), stroke 0.4s' }} />
      </svg>
      <div className="absolute inset-0 grid place-items-center text-center leading-none">
        <div><div className="text-2xl font-bold mono">{Math.round(score)}</div><div className="label mt-1 !text-[9px]">risk</div></div>
      </div>
    </div>
  )
}

export function Bar({ value, max, color = 'var(--brand)' }) {
  return (
    <div className="h-2 overflow-hidden rounded bg-bg2">
      <div className="h-full rounded" style={{ width: `${Math.min(100, (value / max) * 100)}%`, background: color, transition: 'width 0.8s ease-out' }} />
    </div>
  )
}

export function Empty({ title, children }) {
  return (
    <div className="grid place-items-center px-6 py-14 text-center">
      <div>
        <div className="text-base font-semibold">{title}</div>
        <div className="mx-auto mt-1 max-w-md text-sm text-ink2">{children}</div>
      </div>
    </div>
  )
}

export function Toasts({ items, onClose, onOpen }) {
  return (
    <div className="fixed right-4 top-16 z-50 flex w-[min(360px,calc(100vw-32px))] flex-col gap-2">
      {items.map((t) => (
        <div key={t.id} className="toast-in panel flex gap-3 p-3 shadow-2xl" style={{ borderColor: t.color }}>
          <div className="mt-1 h-2.5 w-2.5 shrink-0 rounded-full pulse" style={{ background: t.color, '--ring-c': t.color }} />
          <div className="min-w-0 flex-1">
            <div className="text-sm font-semibold">{t.title}</div>
            <div className="text-xs text-ink2">{t.body}</div>
            {t.incident && <button className="mt-1.5 text-xs font-bold text-brand hover:underline" onClick={() => onOpen(t)}>Open case file</button>}
          </div>
          <button aria-label="Dismiss" className="self-start text-ink3 hover:text-ink" onClick={() => onClose(t.id)}>x</button>
        </div>
      ))}
    </div>
  )
}
