"use client";

import * as React from "react";
import { ExternalLinkIcon, SwordsIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, SeverityIcon } from "@/components/kb";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { strings } from "@/content/strings";
import type { MitreAttackEntry } from "@/lib/api";
import { ATTACK_TACTICS, describeTechnique, findTactic, tacticOrder } from "@/lib/attack";
import { cn } from "@/lib/utils";
import { normalizeSeverity, type Severity } from "@/lib/verdict";

const CELL: Record<Severity, string> = {
  malicious: "border-malicious/30 bg-malicious/[0.07]",
  suspicious: "border-suspicious/30 bg-suspicious/[0.06]",
  info: "border-info/25 bg-info/[0.05]",
};

interface TacticColumn {
  key: string;
  name: string;
  id: string | null;
  entries: MitreAttackEntry[];
}

function buildColumns(entries: MitreAttackEntry[]): TacticColumn[] {
  const map = new Map<string, TacticColumn>();
  for (const entry of entries) {
    const tactic = findTactic(entry.tactic);
    const key = tactic?.id ?? entry.tactic;
    const column = map.get(key) ?? { key, name: tactic?.name ?? entry.tactic, id: tactic?.id ?? null, entries: [] };
    if (!column.entries.some((e) => e.technique_id === entry.technique_id)) column.entries.push(entry);
    map.set(key, column);
  }
  return [...map.values()]
    .sort((a, b) => tacticOrder(a.name) - tacticOrder(b.name) || a.name.localeCompare(b.name))
    .map((c) => ({ ...c, entries: c.entries.sort((a, b) => a.technique_id.localeCompare(b.technique_id)) }));
}

interface AttackTabProps {
  entries: MitreAttackEntry[];
  /** Technique to scroll to and highlight (from an indicator chip). */
  focus?: string | null;
}

/** ATT&CK matrix of the observed tactics (kill-chain order) plus a coverage strip of all 14 tactics. */
export function AttackTab({ entries, focus }: AttackTabProps) {
  const columns = React.useMemo(() => buildColumns(entries), [entries]);
  const techniqueCount = new Set(entries.map((e) => e.technique_id)).size;
  const [highlight, setHighlight] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (!focus) return;
    const el = document.getElementById(`technique-${focus}`);
    if (!el) return;
    el.scrollIntoView({ block: "center", inline: "center", behavior: "smooth" });
    el.focus({ preventScroll: true });
    setHighlight(focus);
    const timer = window.setTimeout(() => setHighlight(null), 2400);
    return () => window.clearTimeout(timer);
  }, [focus]);

  return (
    <Panel aria-labelledby="attack-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="attack-title">
            <SwordsIcon aria-hidden /> {strings.report.attackTitle}
            <span className="font-normal text-muted-foreground">· {strings.report.techniques(techniqueCount)}</span>
          </PanelTitle>
          <PanelDescription>{strings.report.attackHint}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-5">
        {columns.length === 0 ? (
          <Empty className="py-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <SwordsIcon />
              </EmptyMedia>
              <EmptyTitle>{strings.report.attackEmpty}</EmptyTitle>
              <EmptyDescription>{strings.report.attackEmptyHint}</EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <>
            <div>
              <h3 className="mb-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
                {strings.report.attackCoverage}
              </h3>
              <ol className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 lg:grid-cols-7">
                {ATTACK_TACTICS.map((tactic) => {
                  const column = columns.find((c) => c.id === tactic.id);
                  const count = column?.entries.length ?? 0;
                  return (
                    <li
                      key={tactic.id}
                      title={`${tactic.id} ${tactic.name}`}
                      className={cn(
                        "flex items-center justify-between gap-2 rounded-md border px-2 py-1.5 text-xs",
                        count > 0
                          ? "border-primary/30 bg-primary/[0.08] text-foreground"
                          : "border-white/[0.06] text-muted-foreground/70",
                      )}
                    >
                      <span className="truncate">{tactic.name}</span>
                      <span className={cn("font-mono tabular-nums", count === 0 && "opacity-60")}>{count}</span>
                    </li>
                  );
                })}
              </ol>
            </div>

            <div className="-mx-5 overflow-x-auto px-5 pb-1">
              <div className="grid auto-cols-[minmax(14rem,1fr)] grid-flow-col gap-3">
                {columns.map((column) => (
                  <section key={column.key} aria-labelledby={`tactic-${column.key}`} className="min-w-0">
                    <header className="mb-2 border-b border-glass-border pb-2">
                      <h3 id={`tactic-${column.key}`} className="text-sm font-medium text-foreground">
                        {column.name}
                      </h3>
                      <p className="font-mono text-[11px] text-muted-foreground">
                        {column.id ? `${column.id} · ` : ""}
                        {strings.report.techniques(column.entries.length)}
                      </p>
                    </header>
                    <ul className="space-y-2">
                      {column.entries.map((entry) => {
                        const info = describeTechnique(entry.technique_id);
                        const severity = normalizeSeverity(entry.severity);
                        return (
                          <li
                            key={entry.technique_id}
                            id={`technique-${info.id}`}
                            tabIndex={-1}
                            className={cn(
                              "rounded-lg border p-3 transition-shadow outline-none",
                              CELL[severity],
                              highlight === info.id && "ring-2 ring-primary ring-offset-2 ring-offset-background",
                            )}
                          >
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono text-xs font-medium text-foreground">{info.id}</span>
                              <span className="flex items-center gap-1 text-[11px] text-muted-foreground">
                                <SeverityIcon severity={severity} className="size-3.5" />
                                {strings.severity[severity]}
                              </span>
                            </div>
                            {info.name && <p className="mt-1 text-sm font-medium text-foreground">{info.name}</p>}
                            {info.parentName && <p className="text-[11px] text-muted-foreground">{info.parentName}</p>}
                            {entry.indicators.length > 0 && (
                              <div className="mt-2">
                                <p className="sr-only">{strings.report.supportingIndicators}</p>
                                <ul className="space-y-0.5 text-[11px] text-muted-foreground">
                                  {entry.indicators.slice(0, 4).map((title, i) => (
                                    <li key={`${title}-${i}`} className="flex gap-1.5">
                                      <span aria-hidden>·</span>
                                      <span className="min-w-0">{title}</span>
                                    </li>
                                  ))}
                                  {entry.indicators.length > 4 && <li>+{entry.indicators.length - 4}</li>}
                                </ul>
                              </div>
                            )}
                            <a
                              href={info.url}
                              target="_blank"
                              rel="noreferrer noopener"
                              className="mt-2 inline-flex items-center gap-1 rounded-sm text-[11px] text-primary outline-none hover:underline focus-visible:ring-2 focus-visible:ring-ring/60"
                            >
                              {strings.report.viewOnMitre} <ExternalLinkIcon className="size-3" aria-hidden />
                            </a>
                          </li>
                        );
                      })}
                    </ul>
                  </section>
                ))}
              </div>
            </div>
          </>
        )}
      </PanelContent>
    </Panel>
  );
}
