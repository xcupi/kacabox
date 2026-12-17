"use client";

import { ChevronDownIcon, ListChecksIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, SeverityIcon } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { strings } from "@/content/strings";
import type { Indicator } from "@/lib/api";
import { describeTechnique } from "@/lib/attack";
import { groupIndicators } from "@/lib/report";
import { cn } from "@/lib/utils";
import { normalizeSeverity } from "@/lib/verdict";

const ACCENT = {
  malicious: "border-l-malicious/70",
  suspicious: "border-l-suspicious/70",
  info: "border-l-info/60",
} as const;

interface IndicatorsPanelProps {
  indicators: Indicator[];
  /** Jump to a technique on the ATT&CK tab. */
  onTechnique?: (techniqueId: string) => void;
}

export function IndicatorsPanel({ indicators, onTechnique }: IndicatorsPanelProps) {
  const groups = groupIndicators(indicators);
  return (
    <Panel aria-labelledby="indicators-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="indicators-title">
            <ListChecksIcon aria-hidden /> {strings.report.indicators}
            <span className="font-normal text-muted-foreground">· {indicators.length}</span>
          </PanelTitle>
          <PanelDescription>{strings.report.indicatorsHint}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-5">
        {groups.length === 0 ? (
          <p className="text-sm text-muted-foreground">{strings.empty.noIndicators}</p>
        ) : (
          groups.map((group) => (
            <section key={group.severity} aria-labelledby={`indicators-${group.severity}`}>
              <h3
                id={`indicators-${group.severity}`}
                className="mb-2 flex items-center gap-2 text-xs font-medium tracking-wide text-muted-foreground uppercase"
              >
                <SeverityIcon severity={group.severity} className="size-3.5" />
                {strings.severity[group.severity]}
                <span className="font-normal">· {group.items.length}</span>
              </h3>
              <ul className="space-y-2">
                {group.items.map((ind) => (
                  <IndicatorItem key={ind.id} indicator={ind} onTechnique={onTechnique} />
                ))}
              </ul>
            </section>
          ))
        )}
      </PanelContent>
    </Panel>
  );
}

function formatEvidence(value: unknown): string {
  if (Array.isArray(value)) {
    return value.every((v) => typeof v !== "object" || v === null) ? value.join(", ") : JSON.stringify(value);
  }
  if (value && typeof value === "object") return JSON.stringify(value);
  return String(value);
}

const CHIP = "inline-flex h-5 items-center rounded-[5px] border px-1.5 text-[11px] leading-none";

function IndicatorItem({ indicator, onTechnique }: { indicator: Indicator; onTechnique?: (id: string) => void }) {
  const severity = normalizeSeverity(indicator.severity);
  const evidence = Object.entries(indicator.evidence ?? {}).filter(
    ([, v]) => v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0),
  );
  const technique = indicator.mitre_technique ? describeTechnique(indicator.mitre_technique) : null;

  return (
    <li className={cn("rounded-lg border border-l-2 border-white/[0.07] bg-white/[0.02]", ACCENT[severity])}>
      <Collapsible>
        <div className="p-3">
          <div className="flex items-baseline justify-between gap-3">
            <h4 className="min-w-0 text-sm font-medium break-words text-foreground">{indicator.title}</h4>
            <span className="shrink-0 font-mono text-xs text-muted-foreground tabular-nums">
              +{indicator.score_weight}
            </span>
          </div>
          {indicator.description && <p className="mt-1 text-sm text-muted-foreground">{indicator.description}</p>}
          <div className="mt-2 flex flex-wrap items-center gap-1.5">
            {indicator.category && (
              <span
                title={strings.report.category}
                className={cn(CHIP, "border-white/10 bg-white/[0.04] text-muted-foreground")}
              >
                {indicator.category}
              </span>
            )}
            {indicator.source && (
              <span
                title={strings.report.source}
                className={cn(CHIP, "border-white/10 bg-transparent font-mono text-muted-foreground")}
              >
                {indicator.source}
              </span>
            )}
            {technique &&
              (onTechnique ? (
                <button
                  type="button"
                  onClick={() => onTechnique(technique.id)}
                  title={technique.name ?? undefined}
                  className={cn(
                    CHIP,
                    "border-primary/25 bg-primary/10 font-mono text-primary outline-none hover:bg-primary/15 focus-visible:ring-2 focus-visible:ring-ring/60",
                  )}
                >
                  {technique.id}
                  {technique.name && <span className="ml-1 font-sans">{technique.name}</span>}
                </button>
              ) : (
                <span className={cn(CHIP, "border-primary/25 bg-primary/10 font-mono text-primary")}>
                  {technique.id}
                </span>
              ))}
            {evidence.length > 0 && (
              <CollapsibleTrigger asChild>
                <Button variant="ghost" size="xs" className="group ml-auto text-muted-foreground">
                  {strings.report.evidence}
                  <ChevronDownIcon className="transition-transform group-data-[state=open]:rotate-180" />
                </Button>
              </CollapsibleTrigger>
            )}
          </div>
        </div>
        {evidence.length > 0 && (
          <CollapsibleContent>
            <dl className="mx-3 mb-3 grid max-h-72 gap-2 overflow-auto rounded-md border border-white/[0.06] bg-black/25 p-3 font-mono text-xs">
              {evidence.map(([key, value]) => (
                <div key={key} className="grid gap-0.5 sm:grid-cols-[10rem_minmax(0,1fr)] sm:gap-3">
                  <dt className="text-muted-foreground">{key}</dt>
                  <dd className="break-all text-foreground/90">{formatEvidence(value)}</dd>
                </div>
              ))}
            </dl>
          </CollapsibleContent>
        )}
      </Collapsible>
    </li>
  );
}
