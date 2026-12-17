import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";

export const TLP_LEVELS = [
  "TLP:CLEAR",
  "TLP:GREEN",
  "TLP:AMBER",
  "TLP:AMBER+STRICT",
  "TLP:RED",
] as const;

export type TlpLevel = (typeof TLP_LEVELS)[number];

// FIRST TLP 2.0: colored label text on a black background.
const TLP_TEXT: Record<TlpLevel, string> = {
  "TLP:CLEAR": "text-tlp-clear",
  "TLP:GREEN": "text-tlp-green",
  "TLP:AMBER": "text-tlp-amber",
  "TLP:AMBER+STRICT": "text-tlp-amber",
  "TLP:RED": "text-tlp-red",
};

export function normalizeTlp(value?: string | null): TlpLevel {
  const raw = (value ?? "").trim().toUpperCase().replace(/\s+/g, "");
  const withPrefix = raw.startsWith("TLP:") ? raw : `TLP:${raw}`;
  if (withPrefix === "TLP:WHITE") return "TLP:CLEAR"; // TLP 1.0 name
  return (TLP_LEVELS as readonly string[]).includes(withPrefix) ? (withPrefix as TlpLevel) : "TLP:AMBER";
}

interface TlpBadgeProps {
  tlp?: string | null;
  className?: string;
}

/** Traffic Light Protocol label rendered per the FIRST TLP 2.0 color guidance. */
export function TlpBadge({ tlp, className }: TlpBadgeProps) {
  const level = normalizeTlp(tlp);
  return (
    <span
      title={strings.tlp[level]}
      data-tlp={level}
      className={cn(
        "inline-flex h-6 w-fit shrink-0 items-center rounded-sm border border-white/10 bg-black px-1.5 font-mono text-xs font-semibold tracking-wide whitespace-nowrap uppercase",
        TLP_TEXT[level],
        className
      )}
    >
      {level}
    </span>
  );
}
