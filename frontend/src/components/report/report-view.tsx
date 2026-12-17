"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { ArrowLeftIcon, FileQuestionIcon, RotateCwIcon, ServerCrashIcon } from "lucide-react";

import { Panel } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { strings } from "@/content/strings";
import { activeAnalyzers } from "@/lib/analyzers";
import { apiFetch, ApiError, type SampleOverview } from "@/lib/api";
import { recordRecentSample } from "@/lib/recent";
import { explainVerdict, flattenIocs } from "@/lib/report";
import { useSession } from "@/lib/session";

import { AnalyzersTab } from "./analyzers-tab";
import { AttackTab } from "./attack-tab";
import { DetonateDialog } from "./detonate-dialog";
import { FileDetails } from "./file-details";
import { IndicatorsPanel } from "./indicators-panel";
import { IocsTab } from "./iocs-tab";
import { NotesTab } from "./notes-tab";
import { RelationsTab } from "./relations-tab";
import { ReportActions } from "./report-actions";
import { ReportHeader } from "./report-header";
import { RunsTab } from "./runs-tab";
import { StringsTab } from "./strings-tab";
import { ThreatIntelPanel } from "./threat-intel";
import { VerdictBreakdown } from "./verdict-breakdown";

const TABS = ["overview", "iocs", "attack", "relations", "analyzers", "strings", "runs", "notes"] as const;
type TabKey = (typeof TABS)[number];

interface LoadState {
  data: SampleOverview | null;
  error: Error | null;
}

/** Unified sample report: GET /api/v1/samples/{sha256}/overview, tabs kept in ?tab=. */
export function ReportView({ sha256 }: { sha256: string }) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const { canAnalyze } = useSession();
  const [{ data, error }, setState] = React.useState<LoadState>({ data: null, error: null });
  const [focusTechnique, setFocusTechnique] = React.useState<string | null>(null);
  const [detonateOpen, setDetonateOpen] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const overview = await apiFetch<SampleOverview>(`/api/v1/samples/${encodeURIComponent(sha256)}/overview`);
      setState({ data: overview, error: null });
    } catch (err) {
      setState((s) => ({ data: s.data, error: err instanceof Error ? err : new Error(strings.report.loadError) }));
    }
  }, [sha256]);

  React.useEffect(() => {
    setState({ data: null, error: null });
    void load();
  }, [load]);

  React.useEffect(() => {
    if (!data) return;
    recordRecentSample({
      sha256: data.sha256,
      filename: data.filename,
      verdict: data.verdict,
      score: data.threat_score,
    });
    document.title = `${data.filename} — KacaBox`;
  }, [data]);

  // The tab switches immediately; the URL (?tab=) follows so a view can be shared or reloaded.
  const rawTab = searchParams.get("tab");
  const urlTab: TabKey = (TABS as readonly string[]).includes(rawTab ?? "") ? (rawTab as TabKey) : "overview";
  const [tab, setTabState] = React.useState<TabKey>(urlTab);
  React.useEffect(() => setTabState(urlTab), [urlTab]);
  const setTab = React.useCallback(
    (next: string) => {
      setTabState(next as TabKey);
      const params = new URLSearchParams(searchParams.toString());
      if (next === "overview") params.delete("tab");
      else params.set("tab", next);
      const query = params.toString();
      router.replace(`${pathname}${query ? `?${query}` : ""}`, { scroll: false });
    },
    [pathname, router, searchParams],
  );

  const explanation = React.useMemo(() => (data ? explainVerdict(data) : null), [data]);
  const counts = React.useMemo(() => {
    if (!data) return null;
    return {
      iocs: flattenIocs(data.extracted_iocs ?? {}).length,
      attack: new Set(data.mitre_attack.map((m) => m.technique_id)).size,
      relations: data.intel_graph.nodes.filter((n) => n.node_type !== "root_sample").length,
      analyzers: activeAnalyzers(data.static_metadata ?? {}).length,
      strings: data.extracted_iocs?.interesting_strings?.length ?? 0,
      runs: data.runs.length,
      notes: data.notes.length,
    };
  }, [data]);

  if (!data && error) {
    const notFound = error instanceof ApiError && error.status === 404;
    return (
      <Panel>
        <Empty className="py-16">
          <EmptyHeader>
            <EmptyMedia variant="icon">{notFound ? <FileQuestionIcon /> : <ServerCrashIcon />}</EmptyMedia>
            <EmptyTitle>{notFound ? strings.report.notFoundTitle : strings.report.loadError}</EmptyTitle>
            <EmptyDescription>{notFound ? strings.report.notFoundBody : error.message}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent className="flex-row justify-center">
            <Button variant="outline" asChild>
              <Link href="/samples">
                <ArrowLeftIcon /> {strings.report.backToSamples}
              </Link>
            </Button>
            {!notFound && (
              <Button onClick={() => void load()}>
                <RotateCwIcon /> {strings.actions.retry}
              </Button>
            )}
          </EmptyContent>
        </Empty>
      </Panel>
    );
  }

  if (!data || !explanation || !counts) {
    return (
      <div className="space-y-6" aria-busy="true" aria-label={strings.report.loading}>
        <Panel className="space-y-4 p-5">
          <div className="flex items-start gap-4">
            <Skeleton className="size-[76px] rounded-full" />
            <div className="flex-1 space-y-2.5">
              <Skeleton className="h-7 w-48" />
              <Skeleton className="h-6 w-2/3" />
              <Skeleton className="h-4 w-1/2" />
            </div>
          </div>
          <Skeleton className="h-20 w-full" />
        </Panel>
        <Skeleton className="h-9 w-full max-w-2xl" />
        <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_20rem]">
          <Skeleton className="h-80 w-full" />
          <Skeleton className="h-80 w-full" />
        </div>
      </div>
    );
  }

  const tabs: Array<{ key: TabKey; label: string; count?: number }> = [
    { key: "overview", label: strings.report.tabOverview },
    { key: "iocs", label: strings.report.tabIocs, count: counts.iocs },
    { key: "attack", label: strings.report.tabAttack, count: counts.attack },
    { key: "relations", label: strings.report.tabRelations, count: counts.relations },
    { key: "analyzers", label: strings.report.tabAnalyzers, count: counts.analyzers },
    { key: "strings", label: strings.report.tabStrings, count: counts.strings },
    { key: "runs", label: strings.report.tabRuns, count: counts.runs },
    { key: "notes", label: strings.report.tabNotes, count: counts.notes },
  ];

  return (
    <div className="space-y-6">
      <ReportHeader
        data={data}
        explanation={explanation}
        actions={<ReportActions data={data} explanation={explanation} onChanged={() => void load()} />}
      />

      <Tabs value={tab} onValueChange={setTab} className="gap-5">
        <div className="-mx-4 overflow-x-auto border-b border-glass-border px-4 sm:mx-0 sm:px-0">
          <TabsList variant="line" className="h-auto gap-0 p-0">
            {tabs.map((t) => (
              <TabsTrigger
                key={t.key}
                value={t.key}
                className="h-10 flex-none rounded-none px-3 after:bg-primary group-data-[orientation=horizontal]/tabs:after:bottom-0 data-[state=active]:text-foreground"
              >
                {t.label}
                {t.count !== undefined && (
                  <span className="rounded-full bg-white/[0.06] px-1.5 font-mono text-[11px] leading-4 text-muted-foreground tabular-nums">
                    {t.count}
                  </span>
                )}
              </TabsTrigger>
            ))}
          </TabsList>
        </div>

        <TabsContent value="overview">
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_20rem] xl:grid-cols-[minmax(0,1fr)_22rem]">
            <div className="flex min-w-0 flex-col gap-4">
              <VerdictBreakdown explanation={explanation} />
              <IndicatorsPanel
                indicators={data.indicators}
                onTechnique={(id) => {
                  setFocusTechnique(id);
                  setTab("attack");
                }}
              />
            </div>
            <div className="flex min-w-0 flex-col gap-4">
              <FileDetails data={data} />
              <ThreatIntelPanel data={data} />
            </div>
          </div>
        </TabsContent>
        <TabsContent value="iocs">
          <IocsTab iocs={data.extracted_iocs ?? {}} sha256={data.sha256} />
        </TabsContent>
        <TabsContent value="attack">
          <AttackTab entries={data.mitre_attack} focus={tab === "attack" ? focusTechnique : null} />
        </TabsContent>
        <TabsContent value="relations">
          <RelationsTab data={data} />
        </TabsContent>
        <TabsContent value="analyzers">
          <AnalyzersTab data={data} />
        </TabsContent>
        <TabsContent value="strings">
          <StringsTab values={data.extracted_iocs?.interesting_strings ?? []} />
        </TabsContent>
        <TabsContent value="runs">
          <RunsTab runs={data.runs} canAnalyze={canAnalyze} onDetonate={() => setDetonateOpen(true)} />
        </TabsContent>
        <TabsContent value="notes">
          <NotesTab sha256={data.sha256} notes={data.notes} canAnalyze={canAnalyze} onSaved={() => void load()} />
        </TabsContent>
      </Tabs>

      {canAnalyze && (
        <DetonateDialog
          sha256={data.sha256}
          open={detonateOpen}
          onOpenChange={setDetonateOpen}
          onQueued={() => void load()}
        />
      )}
    </div>
  );
}
