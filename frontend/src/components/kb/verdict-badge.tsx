import {
  CircleAlertIcon,
  InfoIcon,
  OctagonAlertIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  ShieldQuestionIcon,
  ShieldXIcon,
  type LucideIcon,
} from "lucide-react";

import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";
import {
  normalizeSeverity,
  normalizeVerdict,
  TONE_CLASSES,
  type Severity,
  type Verdict,
} from "@/lib/verdict";

const VERDICT_ICON: Record<Verdict, LucideIcon> = {
  malicious: ShieldXIcon,
  suspicious: ShieldAlertIcon,
  clean: ShieldCheckIcon,
  unknown: ShieldQuestionIcon,
};

const SEVERITY_ICON: Record<Severity, LucideIcon> = {
  malicious: OctagonAlertIcon,
  suspicious: CircleAlertIcon,
  info: InfoIcon,
};

const SIZE = {
  sm: "h-6 gap-1 px-2 text-xs [&_svg]:size-3.5",
  md: "h-7 gap-1.5 px-2.5 text-sm [&_svg]:size-4",
  lg: "h-9 gap-2 px-3 text-base font-semibold [&_svg]:size-5",
} as const;

interface VerdictBadgeProps {
  verdict?: string | null;
  /** Threat score 0–100; shown after the label when provided. */
  score?: number | null;
  size?: keyof typeof SIZE;
  className?: string;
}

/** Sample verdict. Always pairs color with an icon and a word (never color alone). */
export function VerdictBadge({ verdict, score, size = "sm", className }: VerdictBadgeProps) {
  const v = normalizeVerdict(verdict);
  const Icon = VERDICT_ICON[v];
  return (
    <span
      data-verdict={v}
      className={cn(
        "inline-flex w-fit shrink-0 items-center rounded-md border font-medium whitespace-nowrap",
        SIZE[size],
        TONE_CLASSES[v].soft,
        className
      )}
    >
      <Icon aria-hidden />
      {strings.verdict[v]}
      {score !== null && score !== undefined && (
        <span className="font-mono tabular-nums opacity-80">{score}</span>
      )}
    </span>
  );
}

interface SeverityBadgeProps {
  severity?: string | null;
  /** Optional score contribution, rendered as "+20". */
  weight?: number | null;
  size?: keyof typeof SIZE;
  className?: string;
}

/** Indicator / event severity (malicious, suspicious, info). */
export function SeverityBadge({ severity, weight, size = "sm", className }: SeverityBadgeProps) {
  const s = normalizeSeverity(severity);
  const Icon = SEVERITY_ICON[s];
  return (
    <span
      data-severity={s}
      className={cn(
        "inline-flex w-fit shrink-0 items-center rounded-md border font-medium whitespace-nowrap",
        SIZE[size],
        TONE_CLASSES[s].soft,
        className
      )}
    >
      <Icon aria-hidden />
      {strings.severity[s]}
      {weight !== null && weight !== undefined && weight !== 0 && (
        <span className="font-mono tabular-nums opacity-80">+{weight}</span>
      )}
    </span>
  );
}

/** Verdict shield icon in the verdict color. Decorative unless `label` is set. */
export function VerdictIcon({
  verdict,
  className,
  label,
}: {
  verdict?: string | null;
  className?: string;
  label?: boolean;
}) {
  const v = normalizeVerdict(verdict);
  const Icon = VERDICT_ICON[v];
  return (
    <Icon
      className={cn("size-4 shrink-0", TONE_CLASSES[v].text, className)}
      aria-hidden={label ? undefined : true}
      aria-label={label ? strings.verdict[v] : undefined}
      role={label ? "img" : undefined}
    />
  );
}

/** Severity icon (octagon / circle / info) in the severity color. Decorative unless `label` is set. */
export function SeverityIcon({
  severity,
  className,
  label,
}: {
  severity?: string | null;
  className?: string;
  label?: boolean;
}) {
  const s = normalizeSeverity(severity);
  const Icon = SEVERITY_ICON[s];
  return (
    <Icon
      className={cn("size-4 shrink-0", TONE_CLASSES[s].text, className)}
      aria-hidden={label ? undefined : true}
      aria-label={label ? strings.severity[s] : undefined}
      role={label ? "img" : undefined}
    />
  );
}

/** Verdict-colored dot for compact lists (sidebar, command palette). */
export function VerdictDot({ verdict, className }: { verdict?: string | null; className?: string }) {
  const v = normalizeVerdict(verdict);
  return (
    <span
      aria-label={strings.verdict[v]}
      role="img"
      className={cn("inline-block size-2 shrink-0 rounded-full", TONE_CLASSES[v].dot, className)}
    />
  );
}

/** Small colored dot for dense tables and timelines. */
export function SeverityDot({ severity, className }: { severity?: string | null; className?: string }) {
  const s = normalizeSeverity(severity);
  return (
    <span
      aria-label={strings.severity[s]}
      role="img"
      className={cn("inline-block size-2 shrink-0 rounded-full", TONE_CLASSES[s].dot, className)}
    />
  );
}
