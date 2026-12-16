import { truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/utils";

import { CopyButton } from "./copy-button";

interface CopyableValueProps {
  value: string;
  /** Short label shown before the value, e.g. "SHA-256". */
  label?: string;
  /** Text to display (defaults to `value`), e.g. a defanged IOC. Copy uses the displayed text. */
  display?: string;
  /** Truncate the middle of long values; the full value stays in the tooltip and the copy. */
  truncate?: boolean | { head: number; tail: number };
  className?: string;
}

/** Monospace value (hash, IOC, path) with a copy button. */
export function CopyableValue({ value, label, display, truncate = false, className }: CopyableValueProps) {
  const shown = display ?? value;
  const text =
    truncate === false
      ? shown
      : truncate === true
        ? truncateMiddle(shown, 10, 10)
        : truncateMiddle(shown, truncate.head, truncate.tail);

  return (
    <div className={cn("group/copy flex min-w-0 items-center gap-2", className)}>
      {label && (
        <span className="w-16 shrink-0 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
          {label}
        </span>
      )}
      <code
        title={shown}
        className={cn("min-w-0 font-mono text-[13px] text-foreground/90", truncate === false ? "break-all" : "truncate")}
      >
        {text}
      </code>
      <CopyButton value={shown} label={label ? `Copy ${label}` : undefined} className="-my-1 shrink-0" />
    </div>
  );
}
