import { BugIcon } from "lucide-react";

import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { isAttackTechnique } from "@/lib/sample-stats";
import { cn } from "@/lib/utils";

const CHIP = "inline-flex h-5 max-w-40 items-center gap-1 truncate rounded-[5px] border px-1.5 text-[11px] leading-none";

interface SampleTagsProps {
  family?: string | null;
  tags: readonly string[];
  /** Chips shown before collapsing the rest into "+N". */
  max?: number;
  /** Set false inside links/cards: "+N" becomes plain text (no nested button). */
  interactive?: boolean;
  className?: string;
}

/**
 * Malware family first, then ATT&CK technique IDs, then the remaining tags.
 * Technique IDs are set apart (monospace, accent tint) so they can be scanned.
 */
export function SampleTags({ family, tags, max = 3, interactive = true, className }: SampleTagsProps) {
  const ordered = [...tags].sort((a, b) => Number(isAttackTechnique(b)) - Number(isAttackTechnique(a)));
  const room = Math.max(0, max - (family ? 1 : 0));
  const shown = ordered.slice(0, room);
  const hidden = ordered.slice(room);

  if (!family && tags.length === 0) return <span className="text-xs text-muted-foreground">—</span>;

  return (
    <span className={cn("flex flex-wrap items-center gap-1", className)}>
      {family && (
        <span title={`${strings.samplesPage.family}: ${family}`} className={cn(CHIP, "border-white/12 bg-white/[0.06] font-medium text-foreground")}>
          <BugIcon className="size-3 shrink-0 text-muted-foreground" aria-hidden />
          <span className="truncate">{family}</span>
        </span>
      )}
      {shown.map((tag) => (
        <TagChip key={tag} tag={tag} />
      ))}
      {hidden.length > 0 && !interactive && (
        <span title={hidden.join(", ")} className={cn(CHIP, "border-transparent bg-transparent text-muted-foreground")}>
          {strings.samplesPage.moreTags(hidden.length)}
        </span>
      )}
      {hidden.length > 0 && interactive && (
        <Tooltip>
          <TooltipTrigger asChild>
            <button
              type="button"
              className={cn(CHIP, "border-transparent bg-transparent text-muted-foreground hover:text-foreground")}
              aria-label={hidden.join(", ")}
            >
              {strings.samplesPage.moreTags(hidden.length)}
            </button>
          </TooltipTrigger>
          <TooltipContent className="max-w-64">
            <span className="flex flex-wrap gap-1">
              {hidden.map((tag) => (
                <span key={tag} className="font-mono text-[11px]">
                  {tag}
                </span>
              ))}
            </span>
          </TooltipContent>
        </Tooltip>
      )}
    </span>
  );
}

function TagChip({ tag }: { tag: string }) {
  const technique = isAttackTechnique(tag);
  return (
    <span
      title={technique ? `${strings.samplesPage.attackTechnique} ${tag}` : tag}
      className={cn(
        CHIP,
        technique
          ? "border-primary/25 bg-primary/10 font-mono text-primary"
          : "border-white/8 bg-white/[0.03] text-muted-foreground"
      )}
    >
      {tag}
    </span>
  );
}
