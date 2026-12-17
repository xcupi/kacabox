"use client";

import * as React from "react";
import Link from "next/link";
import {
  BanIcon,
  CircleXIcon,
  ClockIcon,
  FileIcon,
  RefreshCwIcon,
  RotateCwIcon,
  UploadCloudIcon,
  XIcon,
} from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, VerdictBadge } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { formatBytes } from "@/lib/format";
import {
  cancelItem,
  clearFinished,
  enqueueFiles,
  FOCUS_SUBMIT_EVENT,
  isPending,
  reanalyzeItem,
  registerSubmitPanel,
  removeItem,
  retryItem,
  subscribeSubmitEvents,
  useSubmitQueue,
  type SubmitItem,
} from "@/lib/submit-queue";
import { cn } from "@/lib/utils";
import { normalizeVerdict } from "@/lib/verdict";

function hasFiles(event: React.DragEvent): boolean {
  return Array.from(event.dataTransfer?.types ?? []).includes("Files");
}

/**
 * Stage 1 submission. The dropzone is a <label> around a visually hidden file
 * input, so it works with a mouse (click or drop) and with the keyboard (Tab to
 * it, Enter or Space opens the file picker). Several files can be added at once;
 * they are analyzed one after another.
 */
export function SubmitPanel({ className }: { className?: string }) {
  const items = useSubmitQueue();
  const [reanalyze, setReanalyze] = React.useState(false);
  const [dragDepth, setDragDepth] = React.useState(0);
  const [announcement, setAnnouncement] = React.useState("");
  const panelRef = React.useRef<HTMLElement>(null);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const dragging = dragDepth > 0;

  React.useEffect(() => registerSubmitPanel(), []);

  // Arriving from a "Submit sample" shortcut: bring the panel into view and focus the dropzone.
  React.useEffect(() => {
    function focusDropzone(force: boolean) {
      if (!force && window.location.hash !== "#submit") return;
      const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      panelRef.current?.scrollIntoView({ block: "start", behavior: reduce ? "auto" : "smooth" });
      inputRef.current?.focus({ preventScroll: true });
    }
    const onRequest = () => focusDropzone(true);
    focusDropzone(false);
    window.addEventListener(FOCUS_SUBMIT_EVENT, onRequest);
    return () => window.removeEventListener(FOCUS_SUBMIT_EVENT, onRequest);
  }, []);

  // Screen-reader summary of finished files (the visible list updates silently).
  React.useEffect(
    () =>
      subscribeSubmitEvents((event) => {
        if (event.type === "done" && event.item.result) {
          const r = event.item.result;
          setAnnouncement(
            `${event.item.name}: ${strings.upload.done}, ${strings.verdict[normalizeVerdict(r.verdict)]}, score ${r.threat_score}.`
          );
        } else if (event.type === "error") {
          setAnnouncement(`${event.item.name}: ${strings.upload.failed}. ${event.item.error ?? ""}`);
        }
      }),
    []
  );

  function addFiles(list: FileList | null | undefined) {
    if (!list || list.length === 0) return;
    enqueueFiles(Array.from(list), reanalyze);
  }

  const pending = items.filter(isPending).length;
  const finished = items.length - pending;

  return (
    <Panel ref={panelRef} id="submit" className={cn("scroll-mt-20", className)} aria-labelledby="submit-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="submit-title">
            <UploadCloudIcon aria-hidden /> {strings.upload.title}
          </PanelTitle>
          <PanelDescription>{strings.upload.description}</PanelDescription>
        </div>
      </PanelHeader>

      <PanelContent className="space-y-4">
        <label
          onDragEnter={(e) => {
            if (!hasFiles(e)) return;
            e.preventDefault();
            setDragDepth((d) => d + 1);
          }}
          onDragOver={(e) => {
            if (!hasFiles(e)) return;
            e.preventDefault();
            e.dataTransfer.dropEffect = "copy";
          }}
          onDragLeave={() => setDragDepth((d) => Math.max(0, d - 1))}
          onDrop={(e) => {
            e.preventDefault();
            setDragDepth(0);
            addFiles(e.dataTransfer.files);
          }}
          className={cn(
            "group relative flex cursor-pointer flex-col items-center justify-center gap-3 rounded-xl border border-dashed px-6 py-8 text-center transition-colors",
            "border-white/15 bg-white/[0.02] hover:border-primary/50 hover:bg-primary/[0.04]",
            "has-[input:focus-visible]:border-ring has-[input:focus-visible]:ring-[3px] has-[input:focus-visible]:ring-ring/40",
            dragging && "border-primary bg-primary/[0.08]"
          )}
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            className="sr-only"
            aria-label={strings.upload.inputLabel}
            aria-describedby="submit-hint"
            onChange={(e) => {
              addFiles(e.target.files);
              e.target.value = ""; // allow picking the same file again
            }}
          />
          <span
            className={cn(
              "flex size-12 items-center justify-center rounded-full border border-primary/25 bg-primary/10 text-primary shadow-[0_0_28px_-8px_var(--primary)] transition-transform",
              dragging && "scale-110"
            )}
            aria-hidden
          >
            <UploadCloudIcon className="size-6" />
          </span>
          <span className="text-sm font-medium text-foreground">
            {dragging ? (
              strings.upload.dropzoneActive
            ) : (
              <>
                {strings.upload.dropzone}{" "}
                <span className="text-primary underline-offset-4 group-hover:underline">{strings.upload.browse}</span>
              </>
            )}
          </span>
          <span id="submit-hint" className="max-w-md text-xs leading-5 text-balance text-muted-foreground">
            {strings.upload.hint} {strings.upload.limitHint}
          </span>
        </label>

        <div className="flex items-start gap-3">
          <Switch id="submit-reanalyze" checked={reanalyze} onCheckedChange={setReanalyze} className="mt-0.5" />
          <div className="grid gap-0.5">
            <Label htmlFor="submit-reanalyze" className="text-sm font-medium">
              {strings.upload.reanalyze}
            </Label>
            <p className="text-xs text-muted-foreground">{strings.upload.reanalyzeHint}</p>
          </div>
        </div>

        {items.length > 0 && (
          <div className="overflow-hidden rounded-lg border border-glass-border bg-black/15">
            <div className="flex items-center justify-between gap-2 border-b border-glass-border px-3 py-1.5">
              <span className="text-xs font-medium text-muted-foreground">
                {strings.upload.queueTitle} · {strings.upload.queueSummary(items.length, pending)}
              </span>
              {finished > 0 && (
                <Button variant="ghost" size="xs" onClick={clearFinished} className="text-muted-foreground">
                  {strings.upload.clearFinished}
                </Button>
              )}
            </div>
            <ul className="max-h-80 divide-y divide-white/[0.05] overflow-y-auto" aria-label={strings.upload.queueTitle}>
              {items.map((item) => (
                <QueueRow key={item.id} item={item} />
              ))}
            </ul>
          </div>
        )}
        <p className="sr-only" aria-live="polite">
          {announcement}
        </p>
      </PanelContent>
    </Panel>
  );
}

function StatusIcon({ item }: { item: SubmitItem }) {
  switch (item.status) {
    case "queued":
      return <ClockIcon className="size-4 text-muted-foreground" aria-hidden />;
    case "uploading":
    case "analyzing":
      return <Spinner className="size-4 text-primary" />;
    case "done":
      return <FileIcon className="size-4 text-muted-foreground" aria-hidden />;
    case "error":
      return <CircleXIcon className="size-4 text-destructive" aria-hidden />;
    case "cancelled":
      return <BanIcon className="size-4 text-muted-foreground" aria-hidden />;
  }
}

function IconAction({ label, onClick, children }: { label: string; onClick: () => void; children: React.ReactNode }) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon-sm" onClick={onClick} aria-label={label} className="text-muted-foreground hover:text-foreground">
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

function QueueRow({ item }: { item: SubmitItem }) {
  const percent = Math.round(item.progress * 100);
  const result = item.result;

  return (
    <li className="flex flex-wrap items-center gap-x-3 gap-y-2 px-3 py-2.5" data-status={item.status}>
      <StatusIcon item={item} />
      <div className="min-w-0 flex-1 basis-48">
        <div className="flex items-baseline gap-2">
          <span className="truncate text-sm font-medium text-foreground" title={item.name}>
            {item.name}
          </span>
          <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{formatBytes(item.size)}</span>
        </div>
        <div className="mt-1 text-xs text-muted-foreground">
          {item.status === "queued" && strings.upload.queued}
          {item.status === "uploading" && (
            <span className="flex items-center gap-2">
              <Progress value={percent} className="h-1 max-w-48 flex-1" aria-label={`${strings.upload.uploading} ${item.name}`} />
              <span className="tabular-nums">
                {strings.upload.uploading} {percent}%
              </span>
            </span>
          )}
          {item.status === "analyzing" && <span className="text-primary">{strings.upload.analyzing}</span>}
          {item.status === "done" && result && (
            <span className="flex flex-wrap items-center gap-2">
              <VerdictBadge verdict={result.verdict} score={result.threat_score} />
              {result.deduplicated && (
                <span className="rounded-[5px] border border-white/10 px-1.5 py-0.5 text-[11px] text-muted-foreground">
                  {strings.upload.knownSample}
                </span>
              )}
            </span>
          )}
          {item.status === "error" && <span className="text-destructive">{item.error}</span>}
          {item.status === "cancelled" && strings.upload.cancelled}
        </div>
      </div>

      <div className="ml-auto flex shrink-0 items-center gap-1">
        {item.status === "done" && result && (
          <>
            {result.deduplicated && (
              <Button variant="ghost" size="sm" onClick={() => reanalyzeItem(item.id)} className="text-muted-foreground">
                <RefreshCwIcon /> {strings.upload.reanalyzeAction}
              </Button>
            )}
            <Button variant="outline" size="sm" asChild>
              <Link href={`/sample/${result.sha256}`}>{strings.upload.openReport}</Link>
            </Button>
          </>
        )}
        {(item.status === "error" || item.status === "cancelled") && item.size > 0 && (
          <Button variant="ghost" size="sm" onClick={() => retryItem(item.id)}>
            <RotateCwIcon /> {strings.upload.retry}
          </Button>
        )}
        {(item.status === "queued" || item.status === "uploading") && (
          <IconAction label={`${strings.upload.cancel} ${item.name}`} onClick={() => cancelItem(item.id)}>
            <XIcon />
          </IconAction>
        )}
        {(item.status === "done" || item.status === "error" || item.status === "cancelled") && (
          <IconAction label={`${strings.upload.remove}: ${item.name}`} onClick={() => removeItem(item.id)}>
            <XIcon />
          </IconAction>
        )}
      </div>
    </li>
  );
}
