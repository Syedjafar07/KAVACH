const STEPS = [
  ['lab', 'Start the demo site', 'Acme Bank is a real small website on port 9000. Every visit is written to a real access log.'],
  ['lab', 'Check the baseline', 'Kavach learns what normal traffic looks like from real recorded browsing. Record again if you want a fresh baseline.'],
  ['lab', 'Launch an attack', 'Pick brute force, DoS or scan. Real HTTP requests hit the demo site from a separate attacker address.'],
  ['monitor', 'Watch it live', 'Requests appear as they are logged. Kavach groups them per source every 10 seconds and checks rules and the ML model.'],
  ['incidents', 'Respond step by step', 'Open the incident. Investigate, Contain, Eradicate, Recover, Close. Contain really blocks the attacker: the demo site starts answering 403.'],
  ['firewall', 'See the block working', 'Blocked sources are listed here and can be released. Blocked requests are counted.'],
  ['eval', 'Measure it honestly', 'Run the evaluation: 9 attack runs against normal users. See where rules fail and the ML model helps.'],
  ['logs', 'Try a real log file', 'Upload any Apache or Nginx access log (for example the NASA HTTP log) and Kavach analyses it the same way.'],
]

export default function Guide({ onClose, go }) {
  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/60 p-4" onClick={onClose}>
      <div className="panel fade-up max-h-[90vh] w-full max-w-xl overflow-auto p-6" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between">
          <div><div className="label">Demo guide</div><h2 className="text-xl font-bold">How to show Kavach in 5 minutes</h2></div>
          <button className="text-ink3 hover:text-ink" onClick={onClose} aria-label="Close">x</button>
        </div>
        <ol className="mt-4 space-y-3">
          {STEPS.map(([page, title, text], i) => (
            <li key={title} className="flex gap-3">
              <span className="mono grid h-6 w-6 shrink-0 place-items-center rounded-full bg-[var(--brand-soft)] text-xs font-bold text-brand">{i + 1}</span>
              <div className="flex-1"><div className="font-semibold">{title}</div><div className="text-sm text-ink2">{text}</div></div>
              <button className="btn !px-2.5 !py-1 text-xs" onClick={() => go(page)}>Go</button>
            </li>
          ))}
        </ol>
      </div>
    </div>
  )
}
