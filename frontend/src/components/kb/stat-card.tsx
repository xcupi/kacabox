import type { LucideIcon } from "lucide-react";

import { formatNumber } from "@/lib/format";
import { cn } from "@/lib/utils";
import { TONE_CLASSES, type Tone } from "@/lib/verdict";

interface StatCardProps {
  label: string;
  value: number | string | null | undefined;
  icon?: LucideIcon;
  /** Colors the value with a severity tone; omit for neutral metrics. */
  tone?: Tone;
  hint?: React.ReactNode;
  className?: string;
}

/** KPI tile: label, large tabular number, optional hint line. */
export function StatCard({ label, value, icon: Icon, tone, hint, className }: StatCardProps) {
  const display = typeof value === "number" ? formatNumber(value) : (value ?? "—");
  return (
    <div className={cn("glass flex flex-col gap-2 rounded-xl border border-glass-border p-4", className)}>
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        {Icon && <Icon className={cn("size-4", tone ? TONE_CLASSES[tone].text : "text-muted-foreground")} aria-hidden />}
      </div>
      <span
        className={cn(
          "font-mono text-2xl font-semibold tracking-tight tabular-nums",
          tone ? TONE_CLASSES[tone].text : "text-foreground"
        )}
      >
        {display}
      </span>
      {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
    </div>
  );
}
