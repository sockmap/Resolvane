import type { ButtonHTMLAttributes, ReactNode } from "react";

export function Button({ strong = false, ...rest }: ButtonHTMLAttributes<HTMLButtonElement> & { strong?: boolean }) {
  const tone = strong ? "bg-signal text-white hover:bg-ink" : "bg-ink text-white hover:bg-steel";
  return (
    <button
      type="button"
      {...rest}
      className={`inline-flex min-h-11 items-center gap-2 rounded-full px-5 text-sm font-bold transition-colors disabled:opacity-60 ${tone}`}
    />
  );
}

export function Section({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return (
    <section className="min-w-0 border-t-4 border-ink pt-4">
      <div className="mb-4 flex min-h-11 flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-bold">{title}</h2>
        {action}
      </div>
      {children}
    </section>
  );
}

const sweep = 270;
const ticks = Array.from({ length: 11 }, (_, index) => index);

interface GaugeProps {
  label: string;
  value: number | null;
  max: number;
  unit: string;
  detail: string;
  large?: boolean;
}

export function Gauge({ label, value, max, unit, detail, large = false }: GaugeProps) {
  const angle = -sweep / 2 + (Math.min(value ?? 0, max) / max) * sweep;
  const reading = value === null ? "no data" : `${Math.round(value)} ${unit}`;
  return (
    <figure className={`flex w-full flex-col items-center text-center ${large ? "max-w-80" : "max-w-56"}`}>
      <svg viewBox="0 0 200 200" role="img" aria-label={`${label}: ${reading}`} className="w-full">
        <circle cx="100" cy="100" r="95" fill="#fff" stroke="#0b2239" strokeWidth="8" />
        {ticks.map((tick) => (
          <g key={tick} transform={`rotate(${-sweep / 2 + (tick * sweep) / 10} 100 100)`}>
            <line x1="100" y1="14" x2="100" y2={tick % 5 ? 22 : 28} stroke="#0b2239" strokeWidth={tick % 5 ? 2 : 4} />
          </g>
        ))}
        {[0, 0.5, 1].map((part) => {
          const radians = ((-sweep / 2 + part * sweep - 90) * Math.PI) / 180;
          return (
            <text key={part} x={100 + 58 * Math.cos(radians)} y={104 + 58 * Math.sin(radians)} textAnchor="middle" fontSize="12" fill="#37536b">
              {max * part}
            </text>
          );
        })}
        <g className="needle" style={{ transform: `rotate(${angle}deg)`, transformOrigin: "100px 100px" }}>
          <path d="M100 30 105 100 95 100Z" fill="#d3202c" />
          <path d="M100 122 105 100 95 100Z" fill="#0b2239" />
        </g>
        <circle cx="100" cy="100" r="7" fill="#0b2239" />
        <text x="100" y="152" textAnchor="middle" fontSize="24" fontWeight="700" fill="#0b2239">
          {value === null ? "–" : Math.round(value)}
        </text>
        <text x="100" y="170" textAnchor="middle" fontSize="12" fill="#37536b">
          {unit}
        </text>
      </svg>
      <figcaption className="mt-3">
        <span className="block font-bold">{label}</span>
        <span className="text-sm text-steel">{detail}</span>
      </figcaption>
    </figure>
  );
}
