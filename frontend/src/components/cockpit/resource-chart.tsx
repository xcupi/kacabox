"use client";

import * as React from "react";
import { GaugeIcon } from "lucide-react";

import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";

import { formatClock } from "./format";
import type { MetricPoint } from "./types";

const S = strings.cockpit;
const HEIGHT = 120;
const PAD = { top: 8, right: 10, bottom: 20, left: 34 };
/** Two categorical slots, validated together on the panel surface (CVD ΔE 8.9, contrast ≥ 3:1). */
const SERIES = [
  { key: "cpu_percent", label: S.cpu, color: "var(--chart-1)" },
  { key: "ram_percent", label: S.ram, color: "var(--chart-2)" },
] as const;

function useWidth<T extends HTMLElement>(): [React.RefObject<T | null>, number] {
  const ref = React.useRef<T>(null);
  const [width, setWidth] = React.useState(0);
  React.useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const ro = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  return [ref, width];
}

const clamp = (v: number) => Math.max(0, Math.min(100, Number.isFinite(v) ? v : 0));
const pct = (v: number) => `${Math.round(clamp(v))}%`;
/** Short axis clock: 185000 -> "+3:05". */
const axisClock = (ms: number) => {
  const s = Math.max(0, Math.round(ms / 1000));
  return `+${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
};

/** Guest CPU and RAM over the session: two 2px lines, crosshair tooltip, keyboard readout and a table for screen readers. */
export function ResourceChart({ metrics, className }: { metrics: MetricPoint[]; className?: string }) {
  const [boxRef, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = React.useState<number | null>(null);
  const points = React.useMemo(() => [...metrics].sort((a, b) => a.timeshift_ms - b.timeshift_ms), [metrics]);
  const last = points[points.length - 1];

  const plotW = Math.max(0, width - PAD.left - PAD.right);
  const plotH = HEIGHT - PAD.top - PAD.bottom;
  const t0 = points[0]?.timeshift_ms ?? 0;
  const t1 = last?.timeshift_ms ?? 0;
  const span = Math.max(1, t1 - t0);
  const x = (t: number) => PAD.left + (points.length > 1 ? ((t - t0) / span) * plotW : plotW / 2);
  const y = (v: number) => PAD.top + (1 - clamp(v) / 100) * plotH;

  function nearest(clientX: number, rect: DOMRect) {
    const px = clientX - rect.left;
    let best = 0;
    let bestD = Infinity;
    points.forEach((p, i) => {
      const d = Math.abs(x(p.timeshift_ms) - px);
      if (d < bestD) {
        bestD = d;
        best = i;
      }
    });
    return best;
  }

  function onKeyDown(e: React.KeyboardEvent) {
    if (!points.length) return;
    const cur = active ?? points.length - 1;
    if (e.key === "ArrowLeft") setActive(Math.max(0, cur - 1));
    else if (e.key === "ArrowRight") setActive(Math.min(points.length - 1, cur + 1));
    else if (e.key === "Home") setActive(0);
    else if (e.key === "End") setActive(points.length - 1);
    else if (e.key === "Escape") setActive(null);
    else return;
    e.preventDefault();
  }

  const hover = active !== null ? points[active] : null;
  const legendValues = hover ?? last;

  return (
    <section
      aria-labelledby="res-title"
      className={cn("grid gap-2 px-4 pt-3 pb-3", className)}
      data-testid="resource-chart"
    >
      <header className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
        <h2 id="res-title" className="flex items-center gap-2 text-sm font-semibold">
          <GaugeIcon className="size-4 text-muted-foreground" aria-hidden /> {S.resources}
        </h2>
        {legendValues && (
          <ul className="flex items-center gap-3 text-xs" aria-label={S.resources}>
            {SERIES.map((s) => (
              <li key={s.key} className="flex items-center gap-1.5">
                <span className="h-0.5 w-3 rounded-full" style={{ background: s.color }} aria-hidden />
                <span className="text-muted-foreground">{s.label}</span>
                <span className="font-mono font-medium text-foreground tabular-nums">{pct(legendValues[s.key])}</span>
              </li>
            ))}
          </ul>
        )}
      </header>

      <div ref={boxRef} className="relative">
        {points.length === 0 ? (
          <div className="grid h-[120px] place-content-center gap-1 rounded-lg border border-dashed border-glass-border text-center">
            <p className="text-sm font-medium">{S.noMetrics}</p>
            <p className="px-4 text-xs text-muted-foreground">{S.noMetricsHint}</p>
          </div>
        ) : (
          <>
            {width > 0 && (
              <svg
                width={width}
                height={HEIGHT}
                role="img"
                aria-label={`${S.resources}: ${S.cpu} ${pct(last.cpu_percent)}, ${S.ram} ${pct(last.ram_percent)}`}
                tabIndex={0}
                onKeyDown={onKeyDown}
                onFocus={() => setActive((a) => a ?? points.length - 1)}
                onBlur={() => setActive(null)}
                onPointerMove={(e) => setActive(nearest(e.clientX, e.currentTarget.getBoundingClientRect()))}
                onPointerLeave={() => setActive(null)}
                className="block touch-none rounded outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {[0, 50, 100].map((v) => (
                  <g key={v}>
                    <line
                      x1={PAD.left}
                      x2={PAD.left + plotW}
                      y1={y(v)}
                      y2={y(v)}
                      stroke="currentColor"
                      className="text-white/[0.08]"
                      strokeDasharray={v === 0 ? undefined : "2 3"}
                    />
                    <text
                      x={PAD.left - 6}
                      y={y(v)}
                      textAnchor="end"
                      dominantBaseline="middle"
                      className="fill-muted-foreground font-mono text-[10px]"
                    >
                      {v}%
                    </text>
                  </g>
                ))}
                <text x={PAD.left} y={HEIGHT - 4} className="fill-muted-foreground font-mono text-[10px]">
                  {axisClock(t0)}
                </text>
                {points.length > 1 && (
                  <text
                    x={PAD.left + plotW}
                    y={HEIGHT - 4}
                    textAnchor="end"
                    className="fill-muted-foreground font-mono text-[10px]"
                  >
                    {axisClock(t1)}
                  </text>
                )}

                {SERIES.map((s) =>
                  points.length > 1 ? (
                    <path
                      key={s.key}
                      d={points
                        .map((p, i) => `${i ? "L" : "M"}${x(p.timeshift_ms).toFixed(1)} ${y(p[s.key]).toFixed(1)}`)
                        .join(" ")}
                      fill="none"
                      stroke={s.color}
                      strokeWidth={2}
                      strokeLinejoin="round"
                      strokeLinecap="round"
                    />
                  ) : (
                    <circle key={s.key} cx={x(points[0].timeshift_ms)} cy={y(points[0][s.key])} r={4} fill={s.color} />
                  ),
                )}

                {hover && (
                  <g aria-hidden>
                    <line
                      x1={x(hover.timeshift_ms)}
                      x2={x(hover.timeshift_ms)}
                      y1={PAD.top}
                      y2={PAD.top + plotH}
                      stroke="currentColor"
                      className="text-white/30"
                    />
                    {SERIES.map((s) => (
                      <circle
                        key={s.key}
                        cx={x(hover.timeshift_ms)}
                        cy={y(hover[s.key])}
                        r={4}
                        fill={s.color}
                        stroke="var(--card)"
                        strokeWidth={2}
                      />
                    ))}
                  </g>
                )}
              </svg>
            )}

            {hover && width > 0 && (
              <div
                className="pointer-events-none absolute top-1 z-10 grid gap-1 rounded-md border border-glass-border bg-popover/95 px-2.5 py-1.5 text-xs shadow-lg backdrop-blur"
                style={{
                  left: Math.min(Math.max(x(hover.timeshift_ms) + 10, 0), Math.max(0, width - 128)),
                }}
                aria-hidden
              >
                <span className="font-mono text-muted-foreground">{formatClock(hover.timeshift_ms)}</span>
                {SERIES.map((s) => (
                  <span key={s.key} className="flex items-center gap-1.5">
                    <span className="h-0.5 w-3 rounded-full" style={{ background: s.color }} />
                    <span className="font-mono font-semibold tabular-nums">{pct(hover[s.key])}</span>
                    <span className="text-muted-foreground">{s.label}</span>
                  </span>
                ))}
              </div>
            )}

            <table className="sr-only">
              <caption>{S.metricsTable}</caption>
              <thead>
                <tr>
                  <th scope="col">{S.colTime}</th>
                  <th scope="col">{S.cpu}</th>
                  <th scope="col">{S.ram}</th>
                </tr>
              </thead>
              <tbody>
                {points.map((p, i) => (
                  <tr key={`${p.timeshift_ms}-${i}`}>
                    <td>{formatClock(p.timeshift_ms)}</td>
                    <td>{pct(p.cpu_percent)}</td>
                    <td>{pct(p.ram_percent)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>
    </section>
  );
}
