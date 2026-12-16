"use client";

import * as React from "react";
import {
  ActivityIcon,
  ArrowUpRightIcon,
  ChevronDownIcon,
  ClipboardCheckIcon,
  DatabaseIcon,
  DownloadIcon,
  FileCodeIcon,
  FileTextIcon,
  FlaskConicalIcon,
  GlobeIcon,
  KeyRoundIcon,
  PlayIcon,
  RadarIcon,
  SearchIcon,
  SendIcon,
  ShieldXIcon,
  SirenIcon,
  type LucideIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  CopyableValue,
  Panel,
  PanelContent,
  PanelDescription,
  PanelHeader,
  PanelTitle,
  ScoreRing,
  SeverityDot,
  StatCard,
  StatusDot,
  TlpBadge,
  VerdictBadge,
} from "@/components/kb";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { strings } from "@/content/strings";
import { summarizeEvent } from "@/lib/events";
import { formatBytes, formatRelativeTime, formatTimeshift, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/utils";

import { DEMO_NOW, demoEvents, demoRows, demoSample, type DemoEventKind } from "./demo-data";

/** Sample report header: verdict hero, identity, hashes, grouped actions, verdict explanation. */
export function SampleHeaderPreview() {
  const s = demoSample;
  return (
    <Panel className="overflow-hidden">
      <div className="flex flex-col gap-5 p-5 lg:flex-row lg:items-start lg:justify-between">
        <div className="flex min-w-0 items-start gap-4">
          <ScoreRing score={s.score} verdict={s.verdict} size={76} strokeWidth={7} />
          <div className="min-w-0 space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <VerdictBadge verdict={s.verdict} size="md" />
              <Badge variant="outline" className="h-7 rounded-md font-normal text-muted-foreground">
                <FileCodeIcon /> {s.fileType}
              </Badge>
              <TlpBadge tlp="TLP:AMBER" />
            </div>
            <h3 className="truncate text-xl font-semibold tracking-tight">{s.filename}</h3>
            <dl className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-muted-foreground">
              <div className="flex gap-1.5">
                <dt>Size</dt>
                <dd className="font-mono text-foreground tabular-nums">{formatBytes(s.sizeBytes)}</dd>
              </div>
              <div className="flex gap-1.5">
                <dt>Entropy</dt>
                <dd className="font-mono text-foreground tabular-nums">{s.entropy.toFixed(2)}</dd>
              </div>
              <div className="flex gap-1.5">
                <dt>First seen</dt>
                <dd className="text-foreground">{formatRelativeTime(s.firstSeen, DEMO_NOW)}</dd>
              </div>
            </dl>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button onClick={() => toast.info("Opens the detonation dialog (Phase 4).")}>
            <PlayIcon /> {strings.actions.detonate}
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline">
                <SendIcon /> Share &amp; export <ChevronDownIcon className="opacity-60" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-60">
              <DropdownMenuLabel>Push to connector</DropdownMenuLabel>
              <DropdownMenuItem onSelect={() => toast.success("Pushed to OpenCTI (demo)")}>
                <DatabaseIcon /> OpenCTI
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => toast.success("Pushed to MISP (demo)")}>
                <DatabaseIcon /> MISP
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => toast.success("Indexed in ELK (demo)")}>
                <DatabaseIcon /> ELK
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuLabel>Export</DropdownMenuLabel>
              <DropdownMenuItem onSelect={() => toast.success("STIX 2.1 bundle downloaded (demo)")}>
                <FileTextIcon /> STIX 2.1 bundle
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => toast.success("Summary copied for LLM (demo)")}>
                <ClipboardCheckIcon /> Copy summary for LLM
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button variant="ghost" className="text-suspicious hover:text-suspicious">
                <DownloadIcon /> Quarantine ZIP
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{strings.safety.quarantineTitle}</AlertDialogTitle>
                <AlertDialogDescription>{strings.safety.quarantineBody}</AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{strings.actions.cancel}</AlertDialogCancel>
                <AlertDialogAction onClick={() => toast.success("Download started (demo)")}>
                  I understand, download
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
        </div>
      </div>

      <Separator className="bg-glass-border" />
      <div className="grid gap-x-8 gap-y-2.5 px-5 py-4 md:grid-cols-2">
        <CopyableValue label="SHA-256" value={s.sha256} truncate={{ head: 18, tail: 18 }} />
        <CopyableValue label="SHA-1" value={s.sha1} truncate={{ head: 14, tail: 14 }} />
        <CopyableValue label="MD5" value={s.md5} />
        <div className="flex items-center gap-2">
          <span className="w-16 shrink-0 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
            Imphash
          </span>
          <span className="text-xs text-muted-foreground">Not applicable (not a PE file)</span>
        </div>
      </div>

      <div className="flex items-start gap-3 border-t border-malicious/20 bg-malicious/[0.06] px-5 py-3 text-sm">
        <ShieldXIcon className="mt-0.5 size-4 shrink-0 text-malicious" aria-hidden />
        <p className="text-muted-foreground">
          <span className="font-medium text-foreground">Why malicious? </span>
          The score was raised by the extracted file{" "}
          <a href="#" className="font-mono text-primary underline-offset-4 hover:underline">
            {s.child.filename}
          </a>{" "}
          (Malicious · {s.child.score}). No indicators fired on the archive itself.
        </p>
      </div>
    </Panel>
  );
}

export function StatsPreview() {
  return (
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      <StatCard label="Samples analyzed" value={1284} icon={FlaskConicalIcon} hint="12 in the last 24 h" />
      <StatCard
        label="Malicious"
        value={213}
        icon={ShieldXIcon}
        tone="malicious"
        meter={{ value: 213, max: 1284, label: "Malicious share of all samples" }}
        hint="16.6% of all samples"
      />
      <StatCard label="Queued detonations" value={2} icon={RadarIcon} hint="Interactive slots 14 / 16 free" />
      <StatCard
        label="Connectors online"
        value="2 / 3"
        icon={ActivityIcon}
        hint={<StatusDot status="warning" label="ELK unreachable" pulse={false} />}
      />
    </div>
  );
}

export function SamplesTablePreview() {
  return (
    <Panel>
      <PanelHeader>
        <div>
          <PanelTitle>
            <FlaskConicalIcon /> Recent samples
          </PanelTitle>
          <PanelDescription>Sortable, filterable, and every filter is kept in the URL.</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-3">
        <div className="flex flex-col gap-2 sm:flex-row">
          <div className="relative flex-1">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input aria-label="Search samples" placeholder={strings.search.placeholder} className="pl-8" />
          </div>
          <Select defaultValue="all">
            <SelectTrigger aria-label="Filter by verdict" className="w-full sm:w-44">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">{strings.search.allVerdicts}</SelectItem>
              <SelectItem value="malicious">{strings.verdict.malicious}</SelectItem>
              <SelectItem value="suspicious">{strings.verdict.suspicious}</SelectItem>
              <SelectItem value="clean">{strings.verdict.clean}</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="overflow-hidden rounded-lg border border-glass-border bg-card/60">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead className="w-36">Verdict</TableHead>
                <TableHead>Sample</TableHead>
                <TableHead className="hidden md:table-cell">Type</TableHead>
                <TableHead className="hidden lg:table-cell">Tags</TableHead>
                <TableHead className="text-right">Analyzed</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {demoRows.map((row) => (
                <TableRow key={row.sha256} className="cursor-pointer">
                  <TableCell>
                    <VerdictBadge verdict={row.verdict} score={row.score} />
                  </TableCell>
                  <TableCell className="max-w-0 min-w-48">
                    <div className="truncate font-medium text-foreground">{row.filename}</div>
                    <div className="truncate font-mono text-xs text-muted-foreground">
                      {truncateMiddle(row.sha256, 12, 12)}
                    </div>
                  </TableCell>
                  <TableCell className="hidden text-muted-foreground md:table-cell">{row.fileType}</TableCell>
                  <TableCell className="hidden lg:table-cell">
                    <div className="flex flex-wrap gap-1">
                      {row.tags.map((tag) => (
                        <Badge
                          key={tag}
                          variant="outline"
                          className={cn(
                            "rounded-sm font-mono text-[11px] font-normal",
                            /^T\d{4}/.test(tag) ? "border-primary/30 text-primary" : "text-muted-foreground"
                          )}
                        >
                          {tag}
                        </Badge>
                      ))}
                    </div>
                  </TableCell>
                  <TableCell className="text-right text-xs whitespace-nowrap text-muted-foreground">
                    {formatRelativeTime(row.lastAnalyzed, DEMO_NOW)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      </PanelContent>
    </Panel>
  );
}

const EVENT_ICON: Record<DemoEventKind, LucideIcon> = {
  dns: GlobeIcon,
  http: ArrowUpRightIcon,
  file: FileCodeIcon,
  registry: KeyRoundIcon,
  threat: SirenIcon,
};

export function LiveEventsPreview() {
  const [filter, setFilter] = React.useState<"all" | DemoEventKind>("all");
  const rows = demoEvents.filter((e) => filter === "all" || e.kind === filter);
  return (
    <Panel>
      <PanelHeader>
        <div>
          <PanelTitle>
            <ActivityIcon /> Live telemetry
          </PanelTitle>
          <PanelDescription>Each event type gets a readable summary instead of raw JSON.</PanelDescription>
        </div>
        <StatusDot status="live" label="Live" />
      </PanelHeader>
      <PanelContent className="space-y-3">
        <Tabs value={filter} onValueChange={(v) => setFilter(v as typeof filter)} className="-mx-1 overflow-x-auto px-1">
          <TabsList variant="line" className="h-8">
            {(["all", "http", "dns", "file", "registry", "threat"] as const).map((k) => (
              <TabsTrigger key={k} value={k} className="capitalize">
                {k === "all" ? "All" : k === "http" ? "HTTP" : k === "dns" ? "DNS" : k}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
        <ol className="divide-y divide-glass-border overflow-hidden rounded-lg border border-glass-border bg-card/60">
          {rows.map((ev) => {
            const Icon = EVENT_ICON[ev.kind];
            const summary = summarizeEvent(ev.kind, ev.payload);
            return (
              <li key={ev.id} className="flex items-start gap-3 px-3 py-2.5 hover:bg-white/[0.02]">
                <span className="w-14 shrink-0 pt-0.5 text-right font-mono text-xs text-muted-foreground tabular-nums">
                  {formatTimeshift(ev.timeshiftMs)}
                </span>
                <SeverityDot severity={ev.severity} className="mt-1.5" />
                <Icon className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden />
                <div className="min-w-0 flex-1">
                  <div className="truncate font-mono text-[13px] text-foreground" title={summary.title}>
                    {summary.title}
                  </div>
                  <div className="flex flex-wrap gap-x-3 text-xs text-muted-foreground">
                    <span className="font-mono text-primary/90">
                      [{ev.pid}] {ev.process}
                    </span>
                    {summary.detail && <span className="truncate">{summary.detail}</span>}
                  </div>
                </div>
              </li>
            );
          })}
        </ol>
      </PanelContent>
    </Panel>
  );
}
