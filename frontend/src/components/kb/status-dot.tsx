import { cn } from "@/lib/utils";

const STATUS = {
  live: { dot: "bg-clean", ring: "bg-clean/40" },
  connecting: { dot: "bg-suspicious", ring: "bg-suspicious/40" },
  warning: { dot: "bg-suspicious", ring: "bg-suspicious/40" },
  down: { dot: "bg-malicious", ring: "bg-malicious/40" },
  idle: { dot: "bg-unknown", ring: "bg-unknown/30" },
} as const;

export type StatusKind = keyof typeof STATUS;

interface StatusDotProps {
  status: StatusKind;
  /** Visible text next to the dot, e.g. "Live telemetry". */
  label?: string;
  /** Animate a ping ring (only for genuinely live states). */
  pulse?: boolean;
  className?: string;
}

/** Connection / health indicator. Text is always provided for screen readers. */
export function StatusDot({ status, label, pulse = status === "live", className }: StatusDotProps) {
  const s = STATUS[status];
  return (
    <span className={cn("inline-flex items-center gap-2 text-xs text-muted-foreground", className)}>
      <span className="relative flex size-2">
        {pulse && <span className={cn("absolute inline-flex size-full animate-ping rounded-full", s.ring)} />}
        <span className={cn("relative inline-flex size-2 rounded-full", s.dot)} />
      </span>
      {label ? <span>{label}</span> : <span className="sr-only">{status}</span>}
    </span>
  );
}
