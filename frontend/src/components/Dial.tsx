const turns = (count: number) => Array.from({ length: count }, (_, i) => (i * 360) / count)

/** The logo: a small combination dial. */
export function DialMark({ size = 24 }: { size?: number }) {
  return <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" className="shrink-0 text-primary"
    fill="none" stroke="currentColor" strokeWidth={2} strokeLinecap="round">
    <circle cx={12} cy={12} r={10.5} strokeWidth={1.75} />
    {turns(8).map(angle => <path key={angle} d="M12 4.25V5.5" strokeWidth={1.5} transform={`rotate(${angle} 12 12)`} />)}
    <circle cx={12} cy={12} r={3.75} fill="currentColor" stroke="none" />
    <path d="M12 12L16.2 7.8" />
  </svg>
}

/** A combination dial, numbered 0 to 99. `position` is the number under the marker. */
export function DialFace({ position, className = '' }: { position: number; className?: string }) {
  return <svg viewBox="0 0 400 400" aria-hidden="true" className={className}>
    <path d="M193 2h14l-7 13z" className="fill-primary" />
    <circle cx={200} cy={200} r={180} className="fill-card stroke-border" strokeWidth={1.5} />
    <g className="origin-center transition-transform duration-1000 ease-in-out motion-reduce:transition-none"
      style={{ transform: `rotate(${-position * 3.6}deg)` }}>
      {turns(100).map((angle, i) => <path key={i} d={i % 10 === 0 ? 'M200 26v20' : i % 5 === 0 ? 'M200 26v14' : 'M200 26v8'}
        transform={`rotate(${angle} 200 200)`} strokeWidth={i % 10 === 0 ? 2.5 : 1.25}
        className={i % 10 === 0 ? 'stroke-foreground' : 'stroke-muted-foreground'} />)}
      {turns(10).map((angle, i) => <text key={i} x={200} y={68} textAnchor="middle" transform={`rotate(${angle} 200 200)`}
        className="fill-foreground text-[17px] font-semibold">{i * 10}</text>)}
      <circle cx={200} cy={200} r={104} className="fill-muted stroke-border" strokeWidth={1.5} />
      {turns(48).map(angle => <path key={angle} d="M200 98v11" transform={`rotate(${angle} 200 200)`} strokeWidth={3} className="stroke-background" />)}
      <circle cx={200} cy={200} r={82} className="fill-card stroke-border" strokeWidth={1.5} />
      <path d="M200 130v32" strokeWidth={5} strokeLinecap="round" className="stroke-primary" />
    </g>
  </svg>
}

/** A ring that empties as the time runs out. */
export function DialCountdown({ seconds, total }: { seconds: number; total: number }) {
  const length = 2 * Math.PI * 7
  return <svg width={18} height={18} viewBox="0 0 18 18" aria-hidden="true" className="-rotate-90" fill="none" strokeWidth={2.5}>
    <circle cx={9} cy={9} r={7} className="stroke-border" />
    <circle cx={9} cy={9} r={7} className="stroke-primary transition-[stroke-dashoffset] duration-1000 ease-linear motion-reduce:transition-none"
      strokeDasharray={length} strokeDashoffset={length * (1 - seconds / total)} />
  </svg>
}
