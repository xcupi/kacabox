"use client";

import * as React from "react";
import { BinaryIcon, ChevronDownIcon, CpuIcon, SearchIcon } from "lucide-react";

import { CopyButton, Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { strings } from "@/content/strings";
import type { SampleOverview } from "@/lib/api";
import { activeAnalyzers, ANALYZER_GROUPS, extractHighlights, type ActiveAnalyzer } from "@/lib/analyzers";

function JsonBlock({ value, label }: { value: unknown; label: string }) {
  const json = React.useMemo(() => JSON.stringify(value, null, 2), [value]);
  return (
    <Collapsible>
      <div className="flex items-center justify-between gap-2">
        <CollapsibleTrigger asChild>
          <Button variant="ghost" size="xs" className="group -ml-2 text-muted-foreground">
            <ChevronDownIcon className="transition-transform group-data-[state=open]:rotate-180" /> {label}
          </Button>
        </CollapsibleTrigger>
        <CopyButton value={json} label={strings.report.copyJson} />
      </div>
      <CollapsibleContent>
        <pre className="mt-2 max-h-80 overflow-auto rounded-md border border-white/[0.06] bg-black/30 p-3 font-mono text-[11px] leading-5 text-foreground/85">
          {json}
        </pre>
      </CollapsibleContent>
    </Collapsible>
  );
}

function AnalyzerCard({ analyzer }: { analyzer: ActiveAnalyzer }) {
  const highlights = extractHighlights(analyzer.payload);
  return (
    <Panel className="flex flex-col" aria-labelledby={`analyzer-${analyzer.key}`}>
      <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
        <div className="flex min-w-0 items-start gap-2.5">
          <span className="mt-0.5 inline-flex h-5 shrink-0 items-center rounded-[5px] border border-primary/25 bg-primary/10 px-1.5 font-mono text-[10px] font-semibold tracking-wide text-primary uppercase">
            {analyzer.badge}
          </span>
          <h4 id={`analyzer-${analyzer.key}`} className="text-sm font-medium text-foreground">
            {analyzer.label}
          </h4>
        </div>
        <code className="shrink-0 font-mono text-[10px] text-muted-foreground">{analyzer.key}</code>
      </div>
      <div className="flex flex-1 flex-col gap-3 px-5 pb-4">
        {highlights.length > 0 && (
          <dl className="grid gap-1.5">
            {highlights.map((h) => (
              <div
                key={h.key}
                className="grid gap-1 rounded-md border border-white/[0.05] bg-white/[0.02] px-2.5 py-1.5 sm:grid-cols-[minmax(0,11rem)_minmax(0,1fr)] sm:gap-3"
              >
                <dt className="truncate font-mono text-[11px] text-muted-foreground" title={h.key}>
                  {h.key}
                </dt>
                <dd className="font-mono text-[11px] break-all text-foreground/90">{h.value}</dd>
              </div>
            ))}
          </dl>
        )}
        <div className="mt-auto">
          <JsonBlock value={analyzer.payload} label={strings.report.rawOutput} />
        </div>
      </div>
    </Panel>
  );
}

export function AnalyzersTab({ data }: { data: SampleOverview }) {
  const analyzers = React.useMemo(() => activeAnalyzers(data.static_metadata ?? {}), [data.static_metadata]);
  const [query, setQuery] = React.useState("");
  const q = query.trim().toLowerCase();
  const visible = analyzers.filter(
    (a) => !q || a.label.toLowerCase().includes(q) || a.key.includes(q) || a.badge.toLowerCase().includes(q),
  );
  const groups = ANALYZER_GROUPS.map((group) => ({ group, items: visible.filter((a) => a.group === group) })).filter(
    (g) => g.items.length > 0,
  );

  return (
    <div className="space-y-4">
      <Panel aria-labelledby="analyzers-title">
        <PanelHeader>
          <div className="min-w-0">
            <PanelTitle id="analyzers-title">
              <CpuIcon aria-hidden /> {strings.report.analyzersTitle}
              <span className="font-normal text-muted-foreground">· {analyzers.length}</span>
            </PanelTitle>
            <PanelDescription>{strings.report.analyzersHint}</PanelDescription>
          </div>
          {analyzers.length > 4 && (
            <div className="relative w-full max-w-56">
              <SearchIcon
                className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
                aria-hidden
              />
              <Input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={strings.report.analyzerFilter}
                aria-label={strings.report.analyzerFilter}
                className="h-8 bg-background/40 pl-8"
              />
            </div>
          )}
        </PanelHeader>
        {analyzers.length === 0 && (
          <PanelContent>
            <Empty className="py-8">
              <EmptyHeader>
                <EmptyMedia variant="icon">
                  <CpuIcon />
                </EmptyMedia>
                <EmptyTitle>{strings.report.analyzersEmpty}</EmptyTitle>
                <EmptyDescription>{strings.report.analyzersEmptyHint}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          </PanelContent>
        )}
      </Panel>

      {groups.map(({ group, items }) => (
        <section key={group} aria-label={group} className="space-y-3">
          <h3 className="text-xs font-medium tracking-wide text-muted-foreground uppercase">{group}</h3>
          <div className="grid gap-4 lg:grid-cols-2">
            {items.map((analyzer) => (
              <AnalyzerCard key={analyzer.key} analyzer={analyzer} />
            ))}
          </div>
        </section>
      ))}

      <Panel aria-labelledby="static-metadata-title">
        <PanelHeader>
          <PanelTitle id="static-metadata-title">
            <BinaryIcon aria-hidden /> {strings.report.allStaticMetadata}
          </PanelTitle>
        </PanelHeader>
        <PanelContent>
          <JsonBlock
            value={{
              sha256: data.sha256,
              sha1: data.sha1,
              md5: data.md5,
              imphash: data.imphash ?? null,
              ...data.static_metadata,
            }}
            label="static_metadata"
          />
        </PanelContent>
      </Panel>
    </div>
  );
}
