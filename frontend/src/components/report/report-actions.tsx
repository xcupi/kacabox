"use client";

import * as React from "react";
import Link from "next/link";
import {
  ChevronDownIcon,
  ClipboardCopyIcon,
  DatabaseIcon,
  DownloadIcon,
  FileJsonIcon,
  PlayIcon,
  PrinterIcon,
  SendIcon,
} from "lucide-react";
import { toast } from "sonner";

import { TLP_LEVELS, TlpBadge } from "@/components/kb";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { strings } from "@/content/strings";
import { usePublicHealth } from "@/hooks/use-public-health";
import { apiFetch, type PushTarget, type SampleOverview } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import { downloadBlob, downloadJson, fetchFile } from "@/lib/download";
import { buildMarkdownSummary, type VerdictExplanation } from "@/lib/report";
import { useSession } from "@/lib/session";

import { DetonateDialog } from "./detonate-dialog";
import { PUSH_TARGET_NAME, ShareDialog } from "./share-dialog";

interface ReportActionsProps {
  data: SampleOverview;
  explanation: VerdictExplanation;
  /** Reload the report (after a batch run was queued). */
  onChanged: () => void;
}

/**
 * Report actions, grouped: Detonate (primary), Share & export (connectors,
 * STIX with a chosen TLP, Markdown summary) and the quarantine download
 * behind a confirmation. Read-only accounts only get the exports.
 */
export function ReportActions({ data, explanation, onChanged }: ReportActionsProps) {
  const { canAnalyze } = useSession();
  const { health } = usePublicHealth();
  const [detonateOpen, setDetonateOpen] = React.useState(false);
  const [shareTarget, setShareTarget] = React.useState<PushTarget | null>(null);
  const [quarantineOpen, setQuarantineOpen] = React.useState(false);
  const sha = data.sha256;

  async function exportStix(tlp: string) {
    try {
      const bundle = await apiFetch<unknown>(`/api/v1/samples/${sha}/export/stix?tlp=${encodeURIComponent(tlp)}`);
      downloadJson(bundle, `kacabox_${sha.slice(0, 16)}.stix.json`);
      toast.success(strings.report.stixDownloaded(tlp));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : strings.errors.generic);
    }
  }

  async function copySummary() {
    const ok = await copyToClipboard(buildMarkdownSummary(data, explanation));
    if (ok) toast.success(strings.report.summaryCopied);
    else toast.error(strings.errors.generic);
  }

  function downloadQuarantine() {
    toast.promise(
      fetchFile(`/api/v1/samples/${sha}/download`).then((blob) =>
        downloadBlob(blob, `${sha.slice(0, 16)}_quarantine.zip`),
      ),
      {
        loading: strings.actions.download,
        success: strings.report.quarantineDownloaded,
        error: (err: unknown) => (err instanceof Error ? err.message : strings.errors.generic),
      },
    );
  }

  return (
    <div className="flex flex-wrap items-center gap-2 lg:justify-end">
      {canAnalyze && (
        <Button onClick={() => setDetonateOpen(true)}>
          <PlayIcon /> {strings.actions.detonate}
        </Button>
      )}

      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="outline">
            <SendIcon /> {strings.report.shareExport} <ChevronDownIcon className="opacity-60" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-64">
          {canAnalyze && (
            <>
              <DropdownMenuLabel>{strings.report.shareWith}</DropdownMenuLabel>
              {(["opencti", "misp", "elk"] as const).map((target) => (
                <DropdownMenuItem key={target} onSelect={() => setShareTarget(target)}>
                  <DatabaseIcon /> {PUSH_TARGET_NAME[target]}
                  {health && !health.integrations[target] && (
                    <span className="ml-auto text-xs text-muted-foreground">{strings.report.previewOnly}</span>
                  )}
                </DropdownMenuItem>
              ))}
              <DropdownMenuSeparator />
            </>
          )}
          <DropdownMenuLabel>{strings.report.exportHeading}</DropdownMenuLabel>
          <DropdownMenuSub>
            <DropdownMenuSubTrigger>
              <FileJsonIcon /> {strings.report.stixBundle}
            </DropdownMenuSubTrigger>
            <DropdownMenuSubContent className="w-56">
              <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
                {strings.report.stixChooseTlp}
              </DropdownMenuLabel>
              {TLP_LEVELS.map((tlp) => (
                <DropdownMenuItem key={tlp} onSelect={() => void exportStix(tlp)}>
                  <TlpBadge tlp={tlp} />
                </DropdownMenuItem>
              ))}
            </DropdownMenuSubContent>
          </DropdownMenuSub>
          <DropdownMenuItem onSelect={() => void copySummary()}>
            <ClipboardCopyIcon /> {strings.report.copySummary}
          </DropdownMenuItem>
          <DropdownMenuItem asChild>
            <Link href={`/sample/${sha}/print`}>
              <PrinterIcon />
              <span className="grid">
                {strings.print.action}
                <span className="text-xs text-muted-foreground">{strings.print.actionHint}</span>
              </span>
            </Link>
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>

      {canAnalyze && (
        <Button
          variant="ghost"
          className="text-suspicious hover:bg-suspicious/10 hover:text-suspicious"
          onClick={() => setQuarantineOpen(true)}
        >
          <DownloadIcon /> {strings.report.quarantine}
        </Button>
      )}

      {canAnalyze && (
        <>
          <AlertDialog open={quarantineOpen} onOpenChange={setQuarantineOpen}>
            <AlertDialogContent>
              <AlertDialogHeader>
                <AlertDialogTitle>{strings.safety.quarantineTitle}</AlertDialogTitle>
                <AlertDialogDescription>{strings.safety.quarantineBody}</AlertDialogDescription>
              </AlertDialogHeader>
              <AlertDialogFooter>
                <AlertDialogCancel>{strings.actions.cancel}</AlertDialogCancel>
                <AlertDialogAction onClick={downloadQuarantine}>{strings.safety.quarantineConfirm}</AlertDialogAction>
              </AlertDialogFooter>
            </AlertDialogContent>
          </AlertDialog>
          <DetonateDialog sha256={sha} open={detonateOpen} onOpenChange={setDetonateOpen} onQueued={onChanged} />
          <ShareDialog
            sha256={sha}
            target={shareTarget}
            enabled={shareTarget && health ? health.integrations[shareTarget] : undefined}
            onClose={() => setShareTarget(null)}
          />
        </>
      )}
    </div>
  );
}
