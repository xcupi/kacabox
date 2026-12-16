import type { LucideIcon } from "lucide-react";

import { Skeleton } from "@/components/ui/skeleton";
import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";
import { TONE_CLASSES, type Tone } from "@/lib/verdict";

interface StatCardMeter {
  /** Filled amount, e.g. malicious samples. */
  value: number;
  /** The whole, e.g. all samples. */
  max: number;
  /** Accessible name, e.g. "Malicious share of all samples". */
  label: string;
}

interface StatCardProps {
  label: string;
  value: number | string | null | undefined;
  icon?: LucideIcon;
  /** Severity tone for the icon chip and meter; the number itself stays in the text color. */
  tone?: Tone;
  hint?: React.ReactNode;
  /** Optional ratio bar under the value (same-hue track). */
  meter?: StatCardMeter;
  loading?: boolean;
  className?: string;
}

/**
 * KPI tile: label, large value, optional meter and hint.
 * Large standalone numbers use proportional figures (tabular digits look loose at this size).
 */
export function StatCard({ label, value, icon: Icon, tone, hint, meter, loading = false, className }: StatCardProps) {
  const display = typeof value === "number" ? formatNumber(value) : (value ?? "—");
  const ratio = meter && meter.max > 0 ? Math.min(1, Math.max(0, meter.value / meter.max)) : 0;

  return (
    <div className={cn("glass flex min-w-0 flex-col gap-2.5 rounded-xl border border-glass-border p-4", className)}>
      <div className="flex items-start justify-between gap-2">
        <span className="pt-1 text-xs leading-4 font-medium text-muted-foreground">{label}</span>
        {Icon && (
          <span
            className={cn(
              "flex size-7 shrink-0 items-center justify-center rounded-md",
              tone ? TONE_CLASSES[tone].soft : "bg-white/[0.04] text-muted-foreground"
            )}
          >
            <Icon className="size-4" aria-hidden />
          </span>
        )}
      </div>

      {loading ? (
        <Skeleton className="h-8 w-24" />
      ) : (
        <span className="truncate text-[1.75rem] leading-8 font-semibold tracking-tight text-foreground">{display}</span>
      )}

      {meter && !loading && (
        <span
          role="meter"
          aria-label={meter.label}
          aria-valuemin={0}
          aria-valuemax={meter.max}
          aria-valuenow={meter.value}
          className={cn("block h-1.5 w-full overflow-hidden rounded-full", tone ? TONE_CLASSES[tone].track : "bg-white/10")}
        >
          <span
            className={cn("block h-full rounded-full", tone ? TONE_CLASSES[tone].dot : "bg-chart-1")}
            style={{ width: `${ratio * 100}%` }}
          />
        </span>
      )}

      {loading ? (
        <Skeleton className="h-3.5 w-32" />
      ) : (
        hint && <div className="text-xs text-muted-foreground">{hint}</div>
      )}
    </div>
  );
}
