"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  CheckIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  InfoIcon,
  MonitorPlayIcon,
  PlayIcon,
  ServerCogIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Slider } from "@/components/ui/slider";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import { apiFetch, type AnalysisRun } from "@/lib/api";
import {
  ACTION_OPTIONS,
  ADVANCED_KEYS,
  buildDetonationPayload,
  DETONATION_DEFAULTS,
  DURATION_MAX,
  DURATION_MIN,
  DURATION_STEP,
  LOCALE_OPTIONS,
  NETWORK_OPTIONS,
  optionLabel,
  OS_OPTIONS,
  START_OPTIONS,
  toUtcIso,
  validateAdvanced,
  type AdvancedKey,
  type DetonationForm,
  type ExecutionMode,
} from "@/lib/detonation";
import { cn } from "@/lib/utils";

const S = strings.detonation;
const LAST_STEP = S.steps.length - 1;

type ToggleKey =
  | "auto_confirm_uac"
  | "elevate_privileges"
  | "change_extension_to_valid"
  | "enable_script_logging"
  | "enable_ssl_mitm"
  | "capture_memory_dump"
  | "record_video_mp4";

const TOGGLES: Array<{ key: ToggleKey; label: string; hint: string; interactiveOnly?: boolean }> = [
  { key: "auto_confirm_uac", label: S.autoConfirmUac, hint: S.autoConfirmUacHint },
  { key: "elevate_privileges", label: S.elevatePrivileges, hint: S.elevatePrivilegesHint },
  { key: "change_extension_to_valid", label: S.fixExtension, hint: S.fixExtensionHint },
  { key: "enable_script_logging", label: S.scriptLogging, hint: S.scriptLoggingHint },
  { key: "enable_ssl_mitm", label: S.sslMitm, hint: S.sslMitmHint },
  { key: "capture_memory_dump", label: S.memoryDump, hint: S.memoryDumpHint },
  { key: "record_video_mp4", label: S.recordVideo, hint: S.recordVideoHint, interactiveOnly: true },
];

interface DetonateDialogProps {
  sha256: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Called after a batch run was queued (the report reloads its runs). */
  onQueued: () => void;
}

/**
 * Stage 2 detonation in three steps. Every field has a valid default, so the
 * analyst can jump to any step or launch from the last one. Without overrides
 * the request body is exactly what the previous dashboard sent; interactive
 * runs open the live cockpit.
 */
export function DetonateDialog({ sha256, open, onOpenChange, onQueued }: DetonateDialogProps) {
  const router = useRouter();
  const { health } = usePublicHealth();
  const [form, setForm] = React.useState<DetonationForm>(DETONATION_DEFAULTS);
  const [step, setStep] = React.useState(0);
  const [showProblems, setShowProblems] = React.useState(false);
  const [advancedOpen, setAdvancedOpen] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const headingRef = React.useRef<HTMLHeadingElement>(null);
  const movedRef = React.useRef(false);

  React.useEffect(() => {
    if (!open) return;
    setStep(0);
    setError(null);
    setShowProblems(false);
    movedRef.current = false;
  }, [open]);

  // Move focus to the new step's heading so keyboard and screen-reader users follow along.
  React.useEffect(() => {
    if (movedRef.current) headingRef.current?.focus();
  }, [step]);

  function set<K extends keyof DetonationForm>(key: K, value: DetonationForm[K]) {
    setForm((f) => ({ ...f, [key]: value }));
  }

  const problems = validateAdvanced(form);
  const problemFor = (field: AdvancedKey) =>
    showProblems ? problems.find((p) => p.field === field)?.message : undefined;
  const filledAdvanced = ADVANCED_KEYS.filter((k) => form[k].trim() !== "").length;
  const network = NETWORK_OPTIONS.find((n) => n.value === form.network_mode);
  const interactive = form.execution_mode === "interactive";

  function goTo(next: number) {
    if (next > 1 && problems.length > 0) {
      // Execution step has invalid overrides: show them there instead of moving on.
      setShowProblems(true);
      setAdvancedOpen(true);
      if (step !== 1) {
        movedRef.current = true;
        setStep(1);
      }
      return;
    }
    movedRef.current = true;
    setStep(Math.max(0, Math.min(LAST_STEP, next)));
  }

  async function launch() {
    if (problems.length > 0) {
      goTo(LAST_STEP);
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const run = await apiFetch<AnalysisRun>(`/api/v1/submissions/samples/${sha256}/detonate`, {
        method: "POST",
        body: JSON.stringify(buildDetonationPayload(form)),
      });
      // Keep the environment choices for the next run, but not per-sample overrides.
      setForm((f) => ({
        ...f,
        custom_filename: "",
        custom_cmdline: "",
        document_password: "",
        custom_utc_datetime: "",
      }));
      setAdvancedOpen(false);
      onOpenChange(false);
      if (run.execution_mode === "interactive") {
        router.push(`/run/${run.id}/cockpit`);
        return;
      }
      const message = typeof run.summary_json?.message === "string" ? run.summary_json.message : undefined;
      toast.success(S.detonationQueued, { description: message });
      onQueued();
    } catch (err) {
      setError(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setSubmitting(false);
    }
  }

  function onSubmit(event: React.FormEvent) {
    event.preventDefault();
    // Enter in a field moves to the next step; only the last step launches.
    if (step < LAST_STEP) goTo(step + 1);
    else void launch();
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100svh-2rem)] overflow-y-auto sm:max-w-2xl">
        <form onSubmit={onSubmit} className="grid gap-5" noValidate>
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <PlayIcon className="size-4 text-primary" aria-hidden /> {S.title}
            </DialogTitle>
            <DialogDescription>{S.description}</DialogDescription>
          </DialogHeader>

          <Stepper step={step} onStep={goTo} />

          <section aria-labelledby="det-step-title" className="grid min-h-[19rem] content-start gap-5">
            <h3 id="det-step-title" ref={headingRef} tabIndex={-1} className="sr-only">
              {S.stepOf(step + 1, S.steps.length)}: {S.steps[step].title}
            </h3>

            {step === 0 && (
              <>
                <RadioGroup
                  value={form.execution_mode}
                  onValueChange={(v) => set("execution_mode", v as ExecutionMode)}
                  className="grid gap-2 sm:grid-cols-2"
                  aria-label={S.runMode}
                >
                  {(
                    [
                      {
                        value: "interactive",
                        title: S.modeInteractiveTitle,
                        body: S.modeInteractiveBody,
                        icon: MonitorPlayIcon,
                      },
                      { value: "batch", title: S.modeBatchTitle, body: S.modeBatchBody, icon: ServerCogIcon },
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
                {!interactive && health && !health.cape_enabled && (
                  <p className="-mt-2 flex gap-2 text-xs text-muted-foreground">
                    <InfoIcon className="mt-px size-3.5 shrink-0" aria-hidden /> {S.capeDisabled}
                  </p>
                )}

                <div className="grid gap-4 sm:grid-cols-2">
                  <SelectField
                    id="det-os"
                    label={S.guestOs}
                    value={form.os_profile}
                    options={OS_OPTIONS}
                    onChange={(v) => set("os_profile", v)}
                  />
                  <SelectField
                    id="det-network"
                    label={S.network}
                    value={form.network_mode}
                    options={NETWORK_OPTIONS}
                    onChange={(v) => set("network_mode", v)}
                  />
                  <SelectField
                    id="det-locale"
                    label={S.osLocale}
                    value={form.os_locale}
                    options={LOCALE_OPTIONS}
                    onChange={(v) => set("os_locale", v)}
                  />
                </div>

                {network?.realInternet && (
                  <p className="flex gap-2 rounded-lg border border-suspicious/25 bg-suspicious/[0.06] p-3 text-sm text-muted-foreground">
                    <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-suspicious" aria-hidden />
                    {strings.safety.egressWarning}
                  </p>
                )}
              </>
            )}

            {step === 1 && (
              <>
                <div className="grid gap-2.5">
                  <div className="flex items-center justify-between gap-3">
                    <Label id="det-duration-label">{S.duration}</Label>
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">
                      {S.durationValue(form.duration_sec)}
                    </span>
                  </div>
                  <Slider
                    aria-labelledby="det-duration-label"
                    aria-valuetext={S.durationValue(form.duration_sec)}
                    min={DURATION_MIN}
                    max={DURATION_MAX}
                    step={DURATION_STEP}
                    value={[form.duration_sec]}
                    onValueChange={([v]) => set("duration_sec", v)}
                  />
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <SelectField
                    id="det-start"
                    label={S.startFrom}
                    value={form.start_directory}
                    options={START_OPTIONS}
                    onChange={(v) => set("start_directory", v)}
                  />
                  <SelectField
                    id="det-action"
                    label={S.actionScript}
                    value={form.action_script}
                    options={ACTION_OPTIONS}
                    onChange={(v) => set("action_script", v)}
                  />
                </div>

                <Collapsible
                  open={advancedOpen}
                  onOpenChange={setAdvancedOpen}
                  className="rounded-lg border border-glass-border"
                >
                  <CollapsibleTrigger asChild>
                    <button
                      type="button"
                      className="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2.5 text-left text-sm font-medium outline-none hover:bg-white/[0.03] focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <span className="flex items-center gap-2">
                        {S.advancedTitle}
                        {filledAdvanced > 0 && (
                          <span className="rounded-full bg-primary/15 px-1.5 py-px text-[11px] font-medium text-primary">
                            {S.advancedCount(filledAdvanced)}
                          </span>
                        )}
                      </span>
                      <ChevronDownIcon
                        className={cn(
                          "size-4 text-muted-foreground transition-transform",
                          advancedOpen && "rotate-180",
                        )}
                        aria-hidden
                      />
                    </button>
                  </CollapsibleTrigger>
                  <CollapsibleContent className="grid gap-4 border-t border-glass-border px-3 pt-3 pb-3.5">
                    <p className="flex gap-2 text-xs text-muted-foreground">
                      <InfoIcon className="mt-px size-3.5 shrink-0" aria-hidden /> {S.advancedNote}
                    </p>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <TextField
                        id="det-filename"
                        label={S.customFilename}
                        placeholder={S.customFilenamePlaceholder}
                        value={form.custom_filename}
                        onChange={(v) => set("custom_filename", v)}
                        problem={problemFor("custom_filename")}
                        mono
                      />
                      <TextField
                        id="det-password"
                        label={S.documentPassword}
                        placeholder={S.documentPasswordPlaceholder}
                        value={form.document_password}
                        onChange={(v) => set("document_password", v)}
                        problem={problemFor("document_password")}
                        mono
                      />
                    </div>
                    <TextField
                      id="det-cmdline"
                      label={S.customCmdline}
                      placeholder={S.customCmdlinePlaceholder}
                      value={form.custom_cmdline}
                      onChange={(v) => set("custom_cmdline", v)}
                      problem={problemFor("custom_cmdline")}
                      warning={!interactive && form.custom_cmdline.includes(",") ? S.cmdlineCommaWarning : undefined}
                      mono
                    />
                    <TextField
                      id="det-clock"
                      type="datetime-local"
                      label={S.guestClock}
                      hint={S.guestClockHint}
                      value={form.custom_utc_datetime}
                      onChange={(v) => set("custom_utc_datetime", v)}
                      problem={problemFor("custom_utc_datetime")}
                      className="sm:max-w-[16rem]"
                    />
                  </CollapsibleContent>
                </Collapsible>
              </>
            )}

            {step === 2 && (
              <>
                <fieldset className="grid gap-2">
                  <legend className="mb-2 text-sm font-medium">{S.capture}</legend>
                  <div className="grid gap-x-5 gap-y-1 sm:grid-cols-2">
                    {TOGGLES.filter((t) => interactive || !t.interactiveOnly).map((t) => (
                      <div key={t.key} className="flex items-start justify-between gap-3 py-1.5">
                        <div className="grid gap-0.5">
                          <Label htmlFor={`det-${t.key}`} className="text-sm font-normal">
                            {t.label}
                          </Label>
                          <span id={`det-${t.key}-hint`} className="text-xs text-muted-foreground">
                            {t.hint}
                          </span>
                        </div>
                        <Switch
                          id={`det-${t.key}`}
                          checked={form[t.key]}
                          onCheckedChange={(checked) => set(t.key, checked)}
                          aria-describedby={`det-${t.key}-hint`}
                          className="mt-0.5"
                        />
                      </div>
                    ))}
                  </div>
                </fieldset>

                <Summary form={form} />
              </>
            )}
          </section>

          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}

          <DialogFooter className="items-center gap-2 sm:justify-between">
            <span className="hidden text-xs text-muted-foreground sm:block" aria-hidden>
              {S.stepOf(step + 1, S.steps.length)}
            </span>
            <div className="flex flex-col-reverse gap-2 sm:flex-row">
              {step === 0 ? (
                <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
                  {strings.actions.cancel}
                </Button>
              ) : (
                <Button type="button" variant="outline" onClick={() => goTo(step - 1)}>
                  <ChevronLeftIcon /> {S.back}
                </Button>
              )}
              {step < LAST_STEP ? (
                <Button type="submit">
                  {S.next} <ChevronRightIcon />
                </Button>
              ) : (
                <Button type="submit" disabled={submitting}>
                  {submitting ? <Spinner /> : <PlayIcon />}
                  {interactive ? S.launchCockpit : S.queueBatch}
                </Button>
              )}
            </div>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Stepper({ step, onStep }: { step: number; onStep: (step: number) => void }) {
  return (
    <ol aria-label={S.stepsLabel} className="grid grid-cols-3 gap-2">
      {S.steps.map((s, i) => {
        const state = i < step ? "done" : i === step ? "current" : "todo";
        return (
          <li key={s.title} className="min-w-0">
            <button
              type="button"
              onClick={() => onStep(i)}
              aria-current={state === "current" ? "step" : undefined}
              className={cn(
                "group flex w-full min-w-0 items-center gap-2.5 rounded-lg border-t-2 px-1 pt-2.5 text-left outline-none focus-visible:ring-2 focus-visible:ring-ring",
                state === "todo" ? "border-glass-border" : "border-primary",
              )}
            >
              <span
                className={cn(
                  "flex size-6 shrink-0 items-center justify-center rounded-full border font-mono text-[11px] tabular-nums",
                  state === "done" && "border-primary bg-primary text-primary-foreground",
                  state === "current" && "border-primary text-primary",
                  state === "todo" && "border-glass-border text-muted-foreground",
                )}
                aria-hidden
              >
                {state === "done" ? <CheckIcon className="size-3.5" /> : i + 1}
              </span>
              <span className="grid min-w-0">
                <span
                  className={cn(
                    "truncate text-sm",
                    state === "todo" ? "text-muted-foreground" : "font-medium text-foreground",
                  )}
                >
                  {s.title}
                </span>
                <span className="hidden truncate text-xs text-muted-foreground sm:block">{s.hint}</span>
              </span>
            </button>
          </li>
        );
      })}
    </ol>
  );
}

function Summary({ form }: { form: DetonationForm }) {
  const interactive = form.execution_mode === "interactive";
  const overrides = [
    form.custom_filename.trim() && `${S.customFilename}: ${form.custom_filename.trim()}`,
    form.custom_cmdline.trim() && `${S.customCmdline}: ${form.custom_cmdline.trim()}`,
    form.document_password && `${S.documentPassword}: ${S.hidden}`,
    form.custom_utc_datetime.trim() &&
      `${S.guestClock}: ${toUtcIso(form.custom_utc_datetime)?.replace("T", " ").replace("Z", " UTC") ?? "—"}`,
  ].filter(Boolean) as string[];

  const rows: Array<[string, React.ReactNode]> = [
    [S.runMode, interactive ? S.modeInteractiveTitle : S.modeBatchTitle],
    [S.guestOs, optionLabel(OS_OPTIONS, form.os_profile)],
    [S.network, optionLabel(NETWORK_OPTIONS, form.network_mode)],
    [S.osLocale, optionLabel(LOCALE_OPTIONS, form.os_locale)],
    [S.duration, S.durationValue(form.duration_sec)],
    [S.startFrom, optionLabel(START_OPTIONS, form.start_directory)],
    [S.actionScript, optionLabel(ACTION_OPTIONS, form.action_script)],
    [
      S.summaryOverrides,
      overrides.length ? (
        <ul className="grid gap-0.5">
          {overrides.map((o) => (
            <li key={o} className="break-all">
              {o}
            </li>
          ))}
        </ul>
      ) : (
        S.none
      ),
    ],
  ];

  return (
    <section aria-labelledby="det-summary" className="rounded-lg border border-glass-border bg-white/[0.02] p-3.5">
      <h4 id="det-summary" className="mb-2.5 text-sm font-medium">
        {S.summary}
      </h4>
      <dl className="grid gap-x-4 gap-y-1.5 text-sm sm:grid-cols-[9rem_minmax(0,1fr)]">
        {rows.map(([label, value]) => (
          <React.Fragment key={label}>
            <dt className="text-muted-foreground">{label}</dt>
            <dd className="mb-1.5 min-w-0 sm:mb-0">{value}</dd>
          </React.Fragment>
        ))}
      </dl>
    </section>
  );
}

function SelectField({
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

function TextField({
  id,
  label,
  value,
  onChange,
  placeholder,
  hint,
  problem,
  warning,
  type = "text",
  mono,
  className,
}: {
  id: string;
  label: string;
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  hint?: string;
  problem?: string;
  warning?: string;
  type?: "text" | "datetime-local";
  mono?: boolean;
  className?: string;
}) {
  const describedBy = [hint && `${id}-hint`, problem && `${id}-problem`, warning && `${id}-warning`]
    .filter(Boolean)
    .join(" ");
  return (
    <div className={cn("grid content-start gap-1.5", className)}>
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        type={type}
        step={type === "datetime-local" ? 1 : undefined}
        value={value}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={problem ? true : undefined}
        aria-describedby={describedBy || undefined}
        autoComplete="off"
        spellCheck={false}
        className={cn(mono && "font-mono text-[13px]", type === "datetime-local" && "[color-scheme:dark]")}
      />
      {hint && (
        <p id={`${id}-hint`} className="text-xs text-muted-foreground">
          {hint}
        </p>
      )}
      {problem && (
        <p id={`${id}-problem`} className="text-xs text-destructive">
          {problem}
        </p>
      )}
      {warning && (
        <p id={`${id}-warning`} className="flex gap-1.5 text-xs text-suspicious">
          <TriangleAlertIcon className="mt-px size-3.5 shrink-0" aria-hidden /> {warning}
        </p>
      )}
    </div>
  );
}
