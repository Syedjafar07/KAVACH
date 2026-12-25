import { useState } from 'react'

const SHIELD = 'M16 2.5 4.5 7v8.2c0 7 4.7 12.3 11.5 14.3 6.8-2 11.5-7.3 11.5-14.3V7z'
const BEAT = 'M8.5 16.5h4l2-4.5 3.5 9 2.2-4.5h3.3'

export function Logo({ size = 32, alert = false }) {
  const id = `kg${size}${alert ? 'a' : 'n'}`
  const [a, b] = alert ? ['#ff6b7a', '#d6293c'] : ['#5aa2ff', '#2467d6']
  return (
    <svg width={size} height={size} viewBox="0 0 32 32" aria-hidden="true">
      <defs>
        <linearGradient id={id} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0" stopColor={a} />
          <stop offset="1" stopColor={b} />
        </linearGradient>
      </defs>
      <path d={SHIELD} fill={`url(#${id})`} />
      <path d={BEAT} stroke="#fff" strokeWidth="2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  )
}

// Shown once per browser session: the shield is drawn, the pulse line beats, then the name appears.
export function Splash() {
  const [show] = useState(() => {
    try {
      if (sessionStorage.getItem('kavach-splash')) return false
      sessionStorage.setItem('kavach-splash', '1')
    } catch {
      /* private window: just show it */
    }
    return true
  })
  if (!show) return null
  return (
    <div className="splash" aria-hidden="true">
      <div className="flex flex-col items-center gap-4">
        <svg width="120" height="120" viewBox="0 0 32 32">
          <path className="fillshield" d={SHIELD} fill="#2467d6" opacity="0.35" />
          <path className="shield" d={SHIELD} fill="none" stroke="#5aa2ff" strokeWidth="1.2" />
          <path className="beat" d={BEAT} stroke="#fff" strokeWidth="1.6" fill="none" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
        <div className="word text-4xl font-bold tracking-[0.32em] pl-[0.32em]">KAVACH</div>
        <div className="tag text-ink2 text-sm">Watch the traffic. Catch the attack. Respond.</div>
      </div>
    </div>
  )
}
