import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";
import { normalizeVerdict, TONE_CLASSES, verdictFromScore } from "@/lib/verdict";

interface ScoreRingProps {
  /** Threat score 0–100. */
  score: number;
  /** Backend verdict; drives the color. Falls back to the score thresholds when absent. */
  verdict?: string | null;
  /** Outer diameter in px. */
  size?: number;
  strokeWidth?: number;
  /** Show "/100" under the number (only legible at size >= 64). */
  showScale?: boolean;
  className?: string;
}

/** Circular threat-score gauge. The color follows the verdict, the fill follows the score. */
export function ScoreRing({
  score,
  verdict,
  size = 64,
  strokeWidth = 6,
  showScale = size >= 64,
  className,
}: ScoreRingProps) {
  const value = Math.max(0, Math.min(100, Math.round(score)));
  const tone = verdict ? normalizeVerdict(verdict) : verdictFromScore(value);
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const dash = (value / 100) * circumference;
  const color = TONE_CLASSES[tone].stroke;

  return (
    <div
      role="img"
      aria-label={`Threat score ${value} of 100, ${strings.verdict[tone]}`}
      className={cn("relative inline-grid shrink-0 place-items-center", className)}
      style={{ width: size, height: size }}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} className="-rotate-90" aria-hidden>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="oklch(1 0 0 / 8%)"
          strokeWidth={strokeWidth}
        />
        {value > 0 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            stroke={color}
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={`${dash} ${circumference}`}
            style={{ filter: `drop-shadow(0 0 ${Math.max(2, size / 18)}px color-mix(in oklch, ${color} 45%, transparent))` }}
          />
        )}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center leading-none">
        <span
          className={cn("font-mono font-semibold tabular-nums", TONE_CLASSES[tone].text)}
          style={{ fontSize: Math.max(11, size * 0.3) }}
        >
          {value}
        </span>
        {showScale && (
          <span className="mt-0.5 font-mono text-muted-foreground" style={{ fontSize: Math.max(9, size * 0.13) }}>
            /100
          </span>
        )}
      </div>
    </div>
  );
}
