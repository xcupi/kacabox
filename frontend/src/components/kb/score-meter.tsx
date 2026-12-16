import { cn } from "@/lib/utils";
import { normalizeVerdict, TONE_CLASSES } from "@/lib/verdict";

interface ScoreMeterProps {
  score: number;
  /** The verdict colors the bar (the backend verdict also weighs indicator severity, not just the score). */
  verdict?: string | null;
  className?: string;
}

/** Threat score 0–100 as a number plus a thin same-hue meter, for tables and lists. */
export function ScoreMeter({ score, verdict, className }: ScoreMeterProps) {
  const tone = TONE_CLASSES[normalizeVerdict(verdict)];
  const value = Number.isFinite(score) ? Math.min(100, Math.max(0, Math.round(score))) : 0;
  return (
    <span className={cn("inline-flex items-center gap-2", className)}>
      <span className="w-7 text-right font-mono text-xs text-foreground tabular-nums">{value}</span>
      <span
        role="meter"
        aria-label="Threat score"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={value}
        className={cn("block h-1.5 w-12 shrink-0 overflow-hidden rounded-full", tone.track)}
      >
        <span className={cn("block h-full rounded-full", tone.dot)} style={{ width: `${value}%` }} />
      </span>
    </span>
  );
}
