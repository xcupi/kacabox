"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { MonitorPlayIcon, PlayIcon, ServerCogIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Slider } from "@/components/ui/slider";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import { apiFetch, type AnalysisRun } from "@/lib/api";
import { cn } from "@/lib/utils";

/** Options accepted by POST /api/v1/submissions/samples/{sha256}/detonate (DetonationRequest). */
const OS_OPTIONS = [
  { value: "win10_x64", label: "Windows 10 64-bit (Enterprise Eval)" },
  { value: "win11_x64", label: "Windows 11 64-bit (Enterprise Eval)" },
  { value: "ubuntu24_x64", label: "Ubuntu 24.04 64-bit" },
];
const NETWORK_OPTIONS = [
  { value: "inetsim", label: "Simulated network (INetSim)", realInternet: false },
  { value: "tor", label: "Route via Tor", realInternet: true },
  { value: "wireguard_vpn", label: "Controlled internet (WireGuard kill-switch)", realInternet: true },
];
const START_OPTIONS = [
  { value: "temp", label: "Temp directory (%TEMP%)" },
  { value: "desktop", label: "Desktop" },
  { value: "appdata", label: "AppData (%APPDATA%)" },
];
const LOCALE_OPTIONS = [
  { value: "en-US", label: "United States (en-US)" },
  { value: "id-ID", label: "Indonesia (id-ID)" },
  { value: "ru-RU", label: "Russia (ru-RU)" },
  { value: "zh-CN", label: "China (zh-CN)" },
  { value: "ja-JP", label: "Japan (ja-JP)" },
  { value: "de-DE", label: "Germany (de-DE)" },
];
const ACTION_OPTIONS = [
  { value: "default", label: "Default analysis" },
  { value: "heavy_anti_evasion", label: "Heavy anti-evasion" },
  { value: "random_desktop_files", label: "Random desktop files" },
  { value: "simulate_human", label: "Simulate human interaction" },
];

interface DetonationForm {
  execution_mode: "interactive" | "batch";
  os_profile: string;
  network_mode: string;
  duration_sec: number;
  action_script: string;
  auto_confirm_uac: boolean;
  elevate_privileges: boolean;
  change_extension_to_valid: boolean;
  start_directory: string;
  os_locale: string;
  enable_script_logging: boolean;
  enable_ssl_mitm: boolean;
  capture_memory_dump: boolean;
}

/** Same defaults as the previous dashboard. */
const DEFAULTS: DetonationForm = {
  execution_mode: "interactive",
  os_profile: "win10_x64",
  network_mode: "inetsim",
  duration_sec: 180,
  action_script: "default",
  auto_confirm_uac: true,
  elevate_privileges: false,
  change_extension_to_valid: true,
  start_directory: "temp",
  os_locale: "en-US",
  enable_script_logging: true,
  enable_ssl_mitm: true,
  capture_memory_dump: false,
};

type ToggleKey = { [K in keyof DetonationForm]: DetonationForm[K] extends boolean ? K : never }[keyof DetonationForm];

const TOGGLES: Array<{ key: ToggleKey; label: string }> = [
  { key: "auto_confirm_uac", label: strings.report.autoConfirmUac },
  { key: "elevate_privileges", label: strings.report.elevatePrivileges },
  { key: "change_extension_to_valid", label: strings.report.fixExtension },
  { key: "enable_script_logging", label: strings.report.scriptLogging },
  { key: "enable_ssl_mitm", label: strings.report.sslMitm },
  { key: "capture_memory_dump", label: strings.report.memoryDump },
];

interface DetonateDialogProps {
  sha256: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called after a batch run was queued (the report reloads its runs). */
  onQueued: () => void;
}

/**
 * Stage 2 detonation. Sends exactly the request the previous dashboard sent
 * (including record_video_mp4: true); interactive runs open the live cockpit.
 */
export function DetonateDialog({ sha256, open, onOpenChange, onQueued }: DetonateDialogProps) {
  const router = useRouter();
  const { health } = usePublicHealth();
  const [form, setForm] = React.useState<DetonationForm>(DEFAULTS);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (open) setError(null);
  }, [open]);

  function set<K extends keyof DetonationForm>(key: K, value: DetonationForm[K]) {
    setForm((f) => ({ ...f, [key]: value }));
  }

  const network = NETWORK_OPTIONS.find((n) => n.value === form.network_mode);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const run = await apiFetch<AnalysisRun>(`/api/v1/submissions/samples/${sha256}/detonate`, {
        method: "POST",
        body: JSON.stringify({ ...form, record_video_mp4: true }),
      });
      onOpenChange(false);
      if (run.execution_mode === "interactive") {
        router.push(`/run/${run.id}/cockpit`);
        return;
      }
      const message = typeof run.summary_json?.message === "string" ? run.summary_json.message : undefined;
      toast.success(strings.report.detonationQueued, { description: message });
      onQueued();
    } catch (err) {
      setError(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100svh-2rem)] overflow-y-auto sm:max-w-xl">
        <form onSubmit={submit} className="grid gap-5">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <PlayIcon className="size-4 text-primary" aria-hidden /> {strings.report.detonateTitle}
            </DialogTitle>
            <DialogDescription>{strings.report.detonateDescription}</DialogDescription>
          </DialogHeader>

          <RadioGroup
            value={form.execution_mode}
            onValueChange={(v) => set("execution_mode", v as DetonationForm["execution_mode"])}
            className="grid gap-2 sm:grid-cols-2"
            aria-label={strings.report.runMode}
          >
            {(
              [
                {
                  value: "interactive",
                  title: strings.report.modeInteractiveTitle,
                  body: strings.report.modeInteractiveBody,
                  icon: MonitorPlayIcon,
                },
                {
                  value: "batch",
                  title: strings.report.modeBatchTitle,
                  body: strings.report.modeBatchBody,
                  icon: ServerCogIcon,
                },
              ] as const
            ).map((mode) => (
              <Label
                key={mode.value}
                htmlFor={`mode-${mode.value}`}
                className={cn(
                  "flex cursor-pointer items-start gap-3 rounded-lg border p-3 font-normal transition-colors",
                  form.execution_mode === mode.value
                    ? "border-primary/60 bg-primary/[0.08]"
                    : "border-glass-border bg-white/[0.02] hover:bg-white/[0.04]",
                )}
              >
                <RadioGroupItem id={`mode-${mode.value}`} value={mode.value} className="mt-0.5" />
                <span className="grid gap-1">
                  <span className="flex items-center gap-1.5 text-sm font-medium text-foreground">
                    <mode.icon className="size-4 text-muted-foreground" aria-hidden /> {mode.title}
                  </span>
                  <span className="text-xs text-muted-foreground">{mode.body}</span>
                </span>
              </Label>
            ))}
          </RadioGroup>
          {form.execution_mode === "batch" && health && !health.cape_enabled && (
            <p className="-mt-2 text-xs text-muted-foreground">{strings.report.capeDisabled}</p>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            <Field
              id="det-os"
              label={strings.report.guestOs}
              value={form.os_profile}
              options={OS_OPTIONS}
              onChange={(v) => set("os_profile", v)}
            />
            <Field
              id="det-network"
              label={strings.report.network}
              value={form.network_mode}
              options={NETWORK_OPTIONS}
              onChange={(v) => set("network_mode", v)}
            />
            <Field
              id="det-start"
              label={strings.report.startFrom}
              value={form.start_directory}
              options={START_OPTIONS}
              onChange={(v) => set("start_directory", v)}
            />
            <Field
              id="det-locale"
              label={strings.report.osLocale}
              value={form.os_locale}
              options={LOCALE_OPTIONS}
              onChange={(v) => set("os_locale", v)}
            />
          </div>

          {network?.realInternet && (
            <p className="-mt-1 flex gap-2 rounded-lg border border-suspicious/25 bg-suspicious/[0.06] p-3 text-sm text-muted-foreground">
              <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-suspicious" aria-hidden />
              {strings.safety.egressWarning}
            </p>
          )}

          <div className="grid gap-2.5">
            <div className="flex items-center justify-between gap-3">
              <Label id="det-duration-label">{strings.report.duration}</Label>
              <span className="font-mono text-xs text-muted-foreground tabular-nums">
                {strings.report.durationValue(form.duration_sec)}
              </span>
            </div>
            <Slider
              aria-labelledby="det-duration-label"
              min={30}
              max={360}
              step={30}
              value={[form.duration_sec]}
              onValueChange={([v]) => set("duration_sec", v)}
            />
          </div>

          <Field
            id="det-action"
            label={strings.report.actionScript}
            value={form.action_script}
            options={ACTION_OPTIONS}
            onChange={(v) => set("action_script", v)}
          />

          <div className="grid gap-x-4 gap-y-3 sm:grid-cols-2">
            {TOGGLES.map((t) => (
              <div key={t.key} className="flex items-center gap-2.5">
                <Checkbox
                  id={`det-${t.key}`}
                  checked={form[t.key]}
                  onCheckedChange={(checked) => set(t.key, checked === true)}
                />
                <Label htmlFor={`det-${t.key}`} className="text-sm font-normal">
                  {t.label}
                </Label>
              </div>
            ))}
          </div>

          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}

          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {strings.actions.cancel}
            </Button>
            <Button type="submit" disabled={submitting}>
              {submitting ? <Spinner /> : <PlayIcon />}
              {form.execution_mode === "interactive" ? strings.report.launchCockpit : strings.report.queueBatch}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Field({
  id,
  label,
  value,
  options,
  onChange,
}: {
  id: string;
  label: string;
  value: string;
  options: ReadonlyArray<{ value: string; label: string }>;
  onChange: (value: string) => void;
}) {
  return (
    <div className="grid gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Select value={value} onValueChange={onChange}>
        <SelectTrigger id={id} className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {options.map((o) => (
            <SelectItem key={o.value} value={o.value}>
              {o.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </div>
  );
}
