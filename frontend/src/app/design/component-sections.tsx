"use client";

import * as React from "react";
import {
  CircleStopIcon,
  FlaskConicalIcon,
  InboxIcon,
  PlayIcon,
  RotateCwIcon,
  SearchIcon,
  UploadCloudIcon,
} from "lucide-react";
import { toast } from "sonner";

import {
  CopyButton,
  ScoreRing,
  SeverityBadge,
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
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import {
  Empty,
  EmptyContent,
  EmptyDescription,
  EmptyHeader,
  EmptyMedia,
  EmptyTitle,
} from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Kbd, KbdGroup } from "@/components/ui/kbd";
import { Label } from "@/components/ui/label";
import { Progress } from "@/components/ui/progress";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Slider } from "@/components/ui/slider";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { useHydrated } from "@/hooks/use-hydrated";
import { formatBytes, formatDateTime, formatDuration, formatTimeshift } from "@/lib/format";
import { defang, detectIocKind } from "@/lib/ioc";

import { demoIocs } from "./demo-data";

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid gap-3 py-4 md:grid-cols-[180px_1fr] md:items-center">
      <div className="text-sm font-medium text-muted-foreground">{label}</div>
      <div className="flex flex-wrap items-center gap-2">{children}</div>
    </div>
  );
}

export function ButtonsAndBadges() {
  return (
    <div className="divide-y divide-glass-border">
      <Row label="Buttons">
        <Button>
          <PlayIcon /> Detonate
        </Button>
        <Button variant="secondary">Secondary</Button>
        <Button variant="outline">Outline</Button>
        <Button variant="ghost">Ghost</Button>
        <Button variant="destructive">
          <CircleStopIcon /> Stop &amp; finalize
        </Button>
        <Button variant="link">Link</Button>
      </Row>
      <Row label="Sizes & states">
        <Button size="xs">Extra small</Button>
        <Button size="sm">Small</Button>
        <Button>Default</Button>
        <Button size="lg">Large</Button>
        <Button size="icon" variant="outline" aria-label="Reconnect">
          <RotateCwIcon />
        </Button>
        <Button disabled>
          <Spinner /> {strings.upload.analyzing}
        </Button>
      </Row>
      <Row label="Verdict">
        <VerdictBadge verdict="malicious" score={92} />
        <VerdictBadge verdict="suspicious" score={35} />
        <VerdictBadge verdict="clean" score={0} />
        <VerdictBadge verdict="unknown" />
        <VerdictBadge verdict="malicious" size="md" />
        <VerdictBadge verdict="malicious" size="lg" score={92} />
      </Row>
      <Row label="Indicator severity">
        <SeverityBadge severity="malicious" weight={40} />
        <SeverityBadge severity="suspicious" weight={15} />
        <SeverityBadge severity="informative" />
      </Row>
      <Row label="TLP">
        <TlpBadge tlp="TLP:RED" />
        <TlpBadge tlp="TLP:AMBER+STRICT" />
        <TlpBadge tlp="amber" />
        <TlpBadge tlp="TLP:GREEN" />
        <TlpBadge tlp="TLP:WHITE" />
      </Row>
      <Row label="Status">
        <StatusDot status="live" label="Telemetry live" />
        <StatusDot status="connecting" label="VNC connecting" pulse />
        <StatusDot status="warning" label="CAPEv2 disabled" />
        <StatusDot status="down" label="MISP unreachable" />
        <StatusDot status="idle" label="Idle" />
      </Row>
      <Row label="Keyboard">
        <KbdGroup>
          <Kbd>⌘</Kbd>
          <Kbd>K</Kbd>
        </KbdGroup>
        <span className="text-sm text-muted-foreground">{strings.nav.commandPalette}</span>
      </Row>
    </div>
  );
}

export function ScoreRings() {
  return (
    <div className="flex flex-wrap items-end gap-8">
      {[
        { score: 0, verdict: "clean", size: 56 },
        { score: 35, verdict: "suspicious", size: 64 },
        { score: 70, verdict: "malicious", size: 76 },
        { score: 100, verdict: "malicious", size: 96 },
        { score: 0, verdict: "unknown", size: 56 },
      ].map((r) => (
        <div key={`${r.verdict}-${r.score}-${r.size}`} className="flex flex-col items-center gap-2">
          <ScoreRing score={r.score} verdict={r.verdict} size={r.size} strokeWidth={r.size >= 76 ? 7 : 6} />
          <span className="text-xs text-muted-foreground capitalize">{r.verdict}</span>
        </div>
      ))}
    </div>
  );
}

export function FormsDemo() {
  const [duration, setDuration] = React.useState([180]);
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <div className="space-y-4">
        <div className="space-y-2">
          <Label htmlFor="sg-email">{strings.auth.email}</Label>
          <Input id="sg-email" type="email" placeholder="analyst@soc.local" autoComplete="off" />
        </div>
        <div className="space-y-2">
          <Label htmlFor="sg-os">Guest OS</Label>
          <Select defaultValue="win10_x64">
            <SelectTrigger id="sg-os" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="win10_x64">Windows 10 · 64-bit</SelectItem>
              <SelectItem value="win11_x64">Windows 11 · 64-bit</SelectItem>
              <SelectItem value="ubuntu24_x64">Ubuntu 24.04 · 64-bit</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <Label htmlFor="sg-duration">Runtime</Label>
            <span className="font-mono text-sm text-foreground tabular-nums">{formatDuration(duration[0])}</span>
          </div>
          <Slider id="sg-duration" min={30} max={360} step={30} value={duration} onValueChange={setDuration} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="sg-note">Analyst note</Label>
          <Textarea id="sg-note" placeholder="Investigation notes, EDR correlation, containment advice…" rows={3} />
        </div>
      </div>
      <div className="space-y-4">
        <div className="flex items-center justify-between rounded-lg border border-glass-border px-4 py-3">
          <div>
            <Label htmlFor="sg-mitm">SSL/TLS interception</Label>
            <p className="text-xs text-muted-foreground">Decrypt HTTPS through the MITM proxy.</p>
          </div>
          <Switch id="sg-mitm" defaultChecked />
        </div>
        <div className="flex items-center justify-between rounded-lg border border-glass-border px-4 py-3">
          <div>
            <Label htmlFor="sg-mem">Memory dump</Label>
            <p className="text-xs text-muted-foreground">Capture RAM for Volatility at the end of the run.</p>
          </div>
          <Switch id="sg-mem" />
        </div>
        <div className="flex items-center gap-3">
          <Checkbox id="sg-uac" defaultChecked />
          <Label htmlFor="sg-uac" className="font-normal">
            Auto-confirm UAC prompts
          </Label>
        </div>
        <div className="space-y-2">
          <Label>IOC display</Label>
          <ToggleGroup type="single" defaultValue="defanged" variant="outline">
            <ToggleGroupItem value="defanged">Defanged</ToggleGroupItem>
            <ToggleGroupItem value="raw">Raw</ToggleGroupItem>
          </ToggleGroup>
        </div>
        <div className="space-y-2">
          <Label>Upload progress</Label>
          <Progress value={64} aria-label="Upload progress" />
        </div>
      </div>
    </div>
  );
}

export function FeedbackDemo() {
  return (
    <div className="grid gap-6 lg:grid-cols-2">
      <div className="space-y-3">
        <h3 className="text-xs font-semibold tracking-[0.14em] text-muted-foreground uppercase">Loading</h3>
        <div className="space-y-2 rounded-lg border border-glass-border p-4">
          {[0, 1, 2].map((i) => (
            <div key={i} className="flex items-center gap-3">
              <Skeleton className="h-6 w-24" />
              <Skeleton className="h-4 flex-1" />
              <Skeleton className="h-4 w-16" />
            </div>
          ))}
        </div>
      </div>

      <div className="space-y-3">
        <h3 className="text-xs font-semibold tracking-[0.14em] text-muted-foreground uppercase">Empty state</h3>
        <Empty className="rounded-lg border border-dashed border-glass-border py-8">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <InboxIcon />
            </EmptyMedia>
            <EmptyTitle>{strings.empty.noSamples}</EmptyTitle>
            <EmptyDescription>{strings.empty.noSamplesHint}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button size="sm">
              <UploadCloudIcon /> {strings.upload.title}
            </Button>
          </EmptyContent>
        </Empty>
      </div>

      <div className="space-y-3 lg:col-span-2">
        <h3 className="text-xs font-semibold tracking-[0.14em] text-muted-foreground uppercase">
          Overlays & notifications
        </h3>
        <div className="flex flex-wrap gap-2">
          <Dialog>
            <DialogTrigger asChild>
              <Button variant="outline">
                <FlaskConicalIcon /> Open dialog
              </Button>
            </DialogTrigger>
            <DialogContent>
              <DialogHeader>
                <DialogTitle>Launch detonation</DialogTitle>
                <DialogDescription>
                  Dialogs trap focus, close with Esc, and return focus to the trigger.
                </DialogDescription>
              </DialogHeader>
              <div className="space-y-2">
                <Label htmlFor="sg-dlg-name">Custom file name</Label>
                <Input id="sg-dlg-name" placeholder="invoice.exe" />
              </div>
              <DialogFooter>
                <DialogClose asChild>
                  <Button variant="outline">{strings.actions.cancel}</Button>
                </DialogClose>
                <DialogClose asChild>
                  <Button onClick={() => toast.success("Detonation queued (demo)")}>
                    <PlayIcon /> Launch
                  </Button>
                </DialogClose>
              </DialogFooter>
            </DialogContent>
          </Dialog>

          <AlertDialog>
            <AlertDialogTrigger asChild>
              <Button variant="outline" className="text-malicious hover:text-malicious">
                <CircleStopIcon /> Confirm destructive action
              </Button>
            </AlertDialogTrigger>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>Stop and finalize this session?</AlertDialogTitle>
                <AlertDialogDescription>
                  The guest VM is powered off and reverted. Telemetry collected so far is kept.
                </AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>Keep running</AlertDialogCancel>
                <AlertDialogAction variant="destructive" onClick={() => toast("Session finalized (demo)")}>
                  Stop &amp; finalize
                </AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>

          <Tooltip>
            <TooltipTrigger asChild>
              <Button variant="outline">Hover for tooltip</Button>
            </TooltipTrigger>
            <TooltipContent>Tooltips explain icon-only controls</TooltipContent>
          </Tooltip>

          <Button variant="ghost" onClick={() => toast.success("QuickScan finished · Malicious 70/100")}>
            Success toast
          </Button>
          <Button variant="ghost" onClick={() => toast.warning("CAPEv2 is disabled — batch run recorded only")}>
            Warning toast
          </Button>
          <Button variant="ghost" onClick={() => toast.error(strings.errors.network)}>
            Error toast
          </Button>
        </div>
      </div>
    </div>
  );
}

export function IocAndFormatting() {
  const hydrated = useHydrated();
  const now = React.useMemo(() => new Date(), []);
  return (
    <div className="grid gap-6 lg:grid-cols-[1.4fr_1fr]">
      <div className="overflow-hidden rounded-lg border border-glass-border">
        <div className="grid grid-cols-[72px_1fr_auto] gap-3 border-b border-glass-border bg-card/60 px-3 py-2 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
          <span>Type</span>
          <span>Defanged (safe to paste)</span>
          <span className="sr-only">Copy</span>
        </div>
        <ul className="divide-y divide-glass-border">
          {demoIocs.map((ioc) => {
            const safe = defang(ioc);
            return (
              <li key={ioc} className="grid grid-cols-[72px_1fr_auto] items-center gap-3 px-3 py-2">
                <span className="text-xs text-muted-foreground uppercase">{detectIocKind(ioc)}</span>
                <code className="truncate font-mono text-[13px] text-foreground" title={safe}>
                  {safe}
                </code>
                <CopyButton value={safe} label="Copy defanged" />
              </li>
            );
          })}
        </ul>
      </div>
      <dl className="divide-y divide-glass-border rounded-lg border border-glass-border text-sm">
        {[
          ["File size", formatBytes(1_536_000)],
          ["Runtime", formatDuration(185)],
          ["Event offset", formatTimeshift(3400)],
          ["Timestamp", hydrated ? formatDateTime(now) : "—"],
        ].map(([k, v]) => (
          <div key={k} className="flex items-center justify-between gap-4 px-3 py-2">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="font-mono text-foreground tabular-nums">{v}</dd>
          </div>
        ))}
        <div className="flex items-center gap-2 px-3 py-2 text-xs text-muted-foreground">
          <SearchIcon className="size-3.5" /> Dates use a 24-hour, day-first format.
        </div>
      </dl>
    </div>
  );
}
