"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowLeftIcon, FileQuestionIcon, RotateCwIcon, ServerCrashIcon } from "lucide-react";
import * as ResizablePrimitive from "react-resizable-panels";
import { toast } from "sonner";

import { Panel } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { ResizablePanel, ResizablePanelGroup } from "@/components/ui/resizable";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import { useSession } from "@/lib/session";
import { cn } from "@/lib/utils";

import { formatExtend } from "./format";
import { LAYOUT_PRESETS, type LayoutPreset } from "./layout";
import { ProcessDetails, ProcessTree } from "./process-tree";
import { ResourceChart } from "./resource-chart";
import { RunDetailsSheet } from "./run-details";
import { SessionBar } from "./session-bar";
import { TELEMETRY_KINDS, TelemetryPanel } from "./telemetry-panel";
import { telemetryRows, type CockpitSnapshot, type LiveEvent, type SessionPhase, type TelemetryKind } from "./types";
import { sessionPhase, useCockpit, useDeadlineNow, type LinkState } from "./use-cockpit";
import { VncViewport } from "./vnc-viewport";

const S = strings.cockpit;

const layoutStorage = {
  getItem(key: string) {
    try {
      return window.localStorage.getItem(key);
    } catch {
      return null;
    }
  },
  setItem(key: string, value: string) {
    try {
      window.localStorage.setItem(key, value);
    } catch {
      // Storage blocked (private mode): pane sizes just aren't remembered.
    }
  },
};

function useMediaQuery(query: string): boolean | null {
  return React.useSyncExternalStore(
    (onChange) => {
      const mql = window.matchMedia(query);
      mql.addEventListener("change", onChange);
      return () => mql.removeEventListener("change", onChange);
    },
    () => window.matchMedia(query).matches,
    () => null,
  );
}

function describeControl(payload: Record<string, unknown>): string | null {
  switch (payload.action) {
    case "extend_timer":
      return S.controlExtended(formatExtend(Number(payload.extra_seconds) || 0));
    case "vm_reboot_requested":
      return S.controlReboot;
    case "manual_screenshot":
      return S.controlScreenshot;
    case "session_stopped":
      return S.controlStopped;
    default:
      return null;
  }
}

/** Live cockpit for one Stage 2 run: GET /api/v1/runs/{id}/cockpit plus the telemetry WebSocket. */
export function CockpitView({ runId }: { runId: string }) {
  const { canAnalyze, user } = useSession();
  const me = user?.email;
  const [onlyImportant, setOnlyImportant] = React.useState(true);
  const [tab, setTab] = React.useState<TelemetryKind | null>(null);
  const [selectedPid, setSelectedPid] = React.useState<number | null>(null);
  const [pidFilter, setPidFilter] = React.useState(false);
  const [detailsOpen, setDetailsOpen] = React.useState(false);

  // Another analyst acting on the same session shows up as a toast.
  const onEvent = React.useCallback(
    (ev: LiveEvent) => {
      if (ev.event_type !== "control") return;
      const by = typeof ev.payload?.by === "string" ? ev.payload.by : null;
      if (!by || by === me) return;
      const what = describeControl(ev.payload ?? {});
      if (what) toast.info(S.controlByOther(by, what));
    },
    [me],
  );

  const { snap, error, reloading, link, refresh } = useCockpit(runId, onlyImportant, onEvent);
  const now = useDeadlineNow(snap?.run);
  const isDesktop = useMediaQuery("(min-width: 1024px)");
  const mainGroup = ResizablePrimitive.useGroupRef();
  const leftGroup = ResizablePrimitive.useGroupRef();

  const applyLayout = React.useCallback(
    (preset: LayoutPreset) => {
      const p = LAYOUT_PRESETS[preset];
      mainGroup.current?.setLayout({ ...p.main });
      leftGroup.current?.setLayout({ ...p.left });
      toast.success(S.layoutApplied(p.label));
    },
    [mainGroup, leftGroup],
  );

  const filename = snap?.sample_filename;
  React.useEffect(() => {
    if (filename) document.title = `${filename} — ${S.pageTitle} — KacaBox`;
  }, [filename]);

  // Open the first tab that has events, once; after that the analyst decides.
  React.useEffect(() => {
    if (!snap || tab !== null) return;
    setTab(TELEMETRY_KINDS.find((k) => telemetryRows(snap, k).length > 0) ?? "detections");
  }, [snap, tab]);

  if (!snap) {
    if (error?.status === 404) {
      return (
        <Empty className="glass rounded-xl border border-glass-border py-16">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <FileQuestionIcon />
            </EmptyMedia>
            <EmptyTitle>{S.notFoundTitle}</EmptyTitle>
            <EmptyDescription>{S.notFoundBody}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button asChild variant="outline">
              <Link href="/samples">
                <ArrowLeftIcon /> {S.backToSamples}
              </Link>
            </Button>
          </EmptyContent>
        </Empty>
      );
    }
    if (error) {
      return (
        <Empty className="glass rounded-xl border border-glass-border py-16">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <ServerCrashIcon />
            </EmptyMedia>
            <EmptyTitle>{S.loadError}</EmptyTitle>
            <EmptyDescription>{error.message}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" onClick={refresh}>
              <RotateCwIcon /> {strings.actions.retry}
            </Button>
          </EmptyContent>
        </Empty>
      );
    }
    return <CockpitSkeleton />;
  }

  if (isDesktop === null) return <CockpitSkeleton />;

  const phase = sessionPhase(snap.run, now);
  const activeTab: TelemetryKind = tab ?? "detections";
  const selected = selectedPid !== null ? snap.processes.find((p) => p.pid === selectedPid) : undefined;
  const parent =
    selected && selected.ppid !== null && selected.ppid !== undefined
      ? snap.processes.find((p) => p.pid === selected.ppid)
      : undefined;
  const filterPid = selected && pidFilter ? selected.pid : null;
  const spanMs = Math.max(
    snap.run.duration_sec * 1000,
    ...snap.processes.map((p) => Math.max(p.start_ms, p.exit_ms ?? 0)),
  );

  function selectProcess(pid: number | null) {
    setSelectedPid(pid);
    if (pid === null) setPidFilter(false);
  }

  function showActivity(kind: "files" | "registry" | "network") {
    if (!snap || !selected) return;
    setPidFilter(true);
    if (kind !== "network") {
      setTab(kind);
      return;
    }
    const networkTabs: TelemetryKind[] = ["http", "connections", "dns", "detections"];
    setTab(networkTabs.find((k) => telemetryRows(snap, k).some((ev) => ev.pid === selected.pid)) ?? "connections");
  }

  const live = phase === "live" || phase === "overtime" || phase === "starting";
  const viewport = (
    <VncViewport
      snap={snap}
      phase={phase}
      canAnalyze={canAnalyze}
      onShowDetails={() => setDetailsOpen(true)}
      // Phones: a fixed height (an aspect ratio plus a minimum height would force the pane wider than the screen).
      className={isDesktop ? "h-full" : "h-64 sm:aspect-[16/10] sm:h-auto sm:min-h-56"}
    />
  );
  const telemetry = (
    <TelemetryPanel
      snap={snap}
      tab={activeTab}
      onTab={setTab}
      onlyImportant={onlyImportant}
      onOnlyImportant={setOnlyImportant}
      pid={filterPid}
      pidName={selected?.name}
      onClearPid={() => setPidFilter(false)}
      follow={live}
      reloading={reloading}
      className={isDesktop ? "h-full" : "h-[32rem]"}
    />
  );
  const side = (
    <SideColumn
      snap={snap}
      selectedPid={selectedPid}
      onSelect={selectProcess}
      details={
        selected ? (
          <ProcessDetails
            proc={selected}
            parent={parent}
            spanMs={spanMs}
            pidFilter={pidFilter}
            onPidFilter={setPidFilter}
            onSelect={selectProcess}
            onShowActivity={showActivity}
            className="max-h-[55%] min-h-24 shrink overflow-y-auto"
          />
        ) : null
      }
      className={isDesktop ? "h-full" : "max-h-[40rem]"}
    />
  );

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4" data-testid="cockpit" data-phase={phase}>
      <SessionBar
        snap={snap}
        phase={phase}
        link={link}
        canAnalyze={canAnalyze}
        onChanged={refresh}
        onOpenDetails={() => setDetailsOpen(true)}
        onLayout={isDesktop ? applyLayout : undefined}
      />

      {isDesktop ? (
        <DesktopLayout
          viewport={viewport}
          telemetry={telemetry}
          side={side}
          mainGroup={mainGroup}
          leftGroup={leftGroup}
        />
      ) : (
        <div className="grid grid-cols-[minmax(0,1fr)] gap-4">
          {viewport}
          {side}
          {telemetry}
        </div>
      )}

      <RunDetailsSheet run={snap.run} open={detailsOpen} onOpenChange={setDetailsOpen} />
      <LinkAnnouncer link={link} phase={phase} />
    </div>
  );
}

function SideColumn({
  snap,
  selectedPid,
  onSelect,
  details,
  className,
}: {
  snap: CockpitSnapshot;
  selectedPid: number | null;
  onSelect: (pid: number | null) => void;
  details: React.ReactNode;
  className?: string;
}) {
  return (
    <Panel className={cn("min-h-0 overflow-hidden", className)}>
      <ResourceChart metrics={snap.metrics} className="shrink-0 border-b border-glass-border" />
      <ProcessTree
        processes={snap.processes}
        selectedPid={selectedPid}
        onSelect={onSelect}
        className="min-h-44 flex-1"
      />
      {details}
    </Panel>
  );
}

// Dividers stay 12px wide visually; pointers hit them within 24px (WCAG 2.5.8), 37px on touch screens.
const HIT_AREA = { coarse: 37, fine: 24 };

/** Desktop: desktop + telemetry on the left (stacked), resources and processes on the right; all panes resizable. */
function DesktopLayout({
  viewport,
  telemetry,
  side,
  mainGroup,
  leftGroup,
}: {
  viewport: React.ReactNode;
  telemetry: React.ReactNode;
  side: React.ReactNode;
  mainGroup: React.Ref<ResizablePrimitive.GroupImperativeHandle | null>;
  leftGroup: React.Ref<ResizablePrimitive.GroupImperativeHandle | null>;
}) {
  const outer = ResizablePrimitive.useDefaultLayout({ id: "kb-cockpit-main", storage: layoutStorage });
  const left = ResizablePrimitive.useDefaultLayout({ id: "kb-cockpit-left", storage: layoutStorage });
  const preset = LAYOUT_PRESETS.default;
  return (
    <div className="h-[calc(100svh-15.5rem)] min-h-[36rem]">
      <ResizablePanelGroup
        orientation="horizontal"
        id="kb-cockpit-main"
        groupRef={mainGroup}
        resizeTargetMinimumSize={HIT_AREA}
        defaultLayout={outer.defaultLayout}
        onLayoutChanged={outer.onLayoutChanged}
      >
        <ResizablePanel id="work" defaultSize={String(preset.main.work)} minSize="40">
          <ResizablePanelGroup
            orientation="vertical"
            id="kb-cockpit-left"
            groupRef={leftGroup}
            resizeTargetMinimumSize={HIT_AREA}
            defaultLayout={left.defaultLayout}
            onLayoutChanged={left.onLayoutChanged}
          >
            <ResizablePanel id="desktop" defaultSize={String(preset.left.desktop)} minSize="22">
              {viewport}
            </ResizablePanel>
            <Handle direction="vertical" label={S.resizeDesktop} />
            <ResizablePanel id="telemetry" defaultSize={String(preset.left.telemetry)} minSize="20">
              {telemetry}
            </ResizablePanel>
          </ResizablePanelGroup>
        </ResizablePanel>
        <Handle direction="horizontal" label={S.resizeSide} />
        <ResizablePanel id="side" defaultSize={String(preset.main.side)} minSize="22" maxSize="50">
          {side}
        </ResizablePanel>
      </ResizablePanelGroup>
    </div>
  );
}

/** Gap between panes with a small grip; drag it, focus it and use the arrow keys, or pick a preset in More actions. */
function Handle({ direction, label }: { direction: "horizontal" | "vertical"; label: string }) {
  return (
    <ResizablePrimitive.Separator
      aria-label={label}
      className={cn(
        "group/handle relative flex shrink-0 items-center justify-center rounded-md outline-none focus-visible:bg-primary/15",
        direction === "horizontal" ? "w-3" : "h-3",
      )}
    >
      <span
        aria-hidden
        className={cn(
          "rounded-full bg-white/10 transition-colors group-hover/handle:bg-primary/60 group-focus-visible/handle:bg-primary group-data-[separator=active]/handle:bg-primary",
          direction === "horizontal" ? "h-10 w-1" : "h-1 w-10",
        )}
      />
    </ResizablePrimitive.Separator>
  );
}

/** Tells screen-reader users when live updates drop or come back (not on every event). */
function LinkAnnouncer({ link, phase }: { link: LinkState; phase: SessionPhase }) {
  const [message, setMessage] = React.useState("");
  const prev = React.useRef<LinkState>(link);
  React.useEffect(() => {
    if (prev.current === link || phase === "finished" || phase === "failed") {
      prev.current = link;
      return;
    }
    if (link === "live" && prev.current !== "connecting") setMessage(S.linkHintLive);
    if (link === "reconnecting" || link === "offline") setMessage(S.linkHintDown);
    prev.current = link;
  }, [link, phase]);
  return (
    <span className="sr-only" aria-live="polite">
      {message}
    </span>
  );
}

function CockpitSkeleton() {
  return (
    <div className="grid gap-4" aria-busy="true">
      <span className="sr-only" aria-live="polite">
        {S.loading}
      </span>
      <Skeleton className="h-28 rounded-xl" />
      <div className="grid gap-4 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <div className="grid gap-4">
          <Skeleton className="h-80 rounded-xl" />
          <Skeleton className="h-56 rounded-xl" />
        </div>
        <Skeleton className="h-[38rem] rounded-xl" />
      </div>
    </div>
  );
}
