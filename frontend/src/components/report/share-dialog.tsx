"use client";

import * as React from "react";
import { DownloadIcon, SendIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { TLP_LEVELS, TlpBadge, type TlpLevel } from "@/components/kb";
import { Button } from "@/components/ui/button";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { apiFetch, type PushResult, type PushTarget } from "@/lib/api";
import { downloadJson } from "@/lib/download";

export const PUSH_TARGET_NAME: Record<PushTarget, string> = { opencti: "OpenCTI", misp: "MISP", elk: "ELK" };

const DESCRIPTION: Record<PushTarget, string> = {
  opencti: strings.report.shareOpencti,
  misp: strings.report.shareMisp,
  elk: strings.report.shareElk,
};

interface ShareDialogProps {
  sha256: string;
  /** Connector to push to; null keeps the dialog closed. */
  target: PushTarget | null;
  /** Connector enabled on the server (from /health); undefined while unknown. */
  enabled: boolean | undefined;
  onClose: () => void;
}

/**
 * Confirms a push to OpenCTI, MISP or ELK with an explicit TLP marking (and a
 * ticket reference for MISP). Uses the existing push endpoints unchanged.
 * When the connector is disabled the server returns a preview instead of
 * sending; the analyst can download that preview.
 */
export function ShareDialog({ sha256, target, enabled, onClose }: ShareDialogProps) {
  const [tlp, setTlp] = React.useState<TlpLevel>("TLP:AMBER");
  const [ticket, setTicket] = React.useState("");
  const [sending, setSending] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [result, setResult] = React.useState<PushResult | null>(null);
  const [shown, setShown] = React.useState<PushTarget>(target ?? "opencti");

  React.useEffect(() => {
    if (!target) return;
    setShown(target);
    setTlp("TLP:AMBER");
    setTicket("");
    setError(null);
    setResult(null);
  }, [target]);

  const name = PUSH_TARGET_NAME[shown];
  const usesTlp = shown !== "elk";

  async function send(event: React.FormEvent) {
    event.preventDefault();
    setSending(true);
    setError(null);
    try {
      const body =
        shown === "elk"
          ? undefined
          : JSON.stringify({ tlp, ticket_ref: shown === "misp" && ticket.trim() ? ticket.trim() : null });
      const res = await apiFetch<PushResult>(`/api/v1/samples/${sha256}/push/${shown}`, { method: "POST", body });
      if (res.pushed) {
        const detail =
          typeof res.object_count === "number"
            ? `${res.object_count} STIX objects`
            : res.index
              ? `Index ${res.index}`
              : usesTlp
                ? tlp
                : undefined;
        toast.success(strings.report.shareSent(name), { description: detail });
        onClose();
      } else {
        setResult(res);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setSending(false);
    }
  }

  const preview = result ? (result.bundle_preview ?? result.event_preview ?? result.ecs_preview) : undefined;

  return (
    <Dialog open={target !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={send} className="grid gap-4">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <SendIcon className="size-4 text-primary" aria-hidden /> {strings.report.shareTitle(name)}
            </DialogTitle>
            <DialogDescription>{DESCRIPTION[shown]}</DialogDescription>
          </DialogHeader>

          {result ? (
            <div className="space-y-3" role="status">
              <div className="flex gap-3 rounded-lg border border-suspicious/25 bg-suspicious/[0.06] p-3 text-sm">
                <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-suspicious" aria-hidden />
                <p className="text-muted-foreground">
                  <span className="font-medium text-foreground">{strings.report.shareNotSent(name)}. </span>
                  {result.reason}
                </p>
              </div>
              {preview !== undefined && (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => downloadJson(preview, `kacabox_${sha256.slice(0, 16)}_${shown}_preview.json`)}
                >
                  <DownloadIcon /> {strings.report.downloadPreview}
                </Button>
              )}
            </div>
          ) : (
            <div className="grid gap-4">
              {enabled === false && (
                <p className="rounded-lg border border-glass-border bg-white/[0.03] p-3 text-sm text-muted-foreground">
                  {strings.report.shareDisabled(name)}
                </p>
              )}
              {usesTlp && (
                <div className="grid gap-1.5">
                  <Label htmlFor="share-tlp">{strings.report.noteTlp}</Label>
                  <Select value={tlp} onValueChange={(v) => setTlp(v as TlpLevel)}>
                    <SelectTrigger id="share-tlp" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {TLP_LEVELS.map((level) => (
                        <SelectItem key={level} value={level}>
                          <TlpBadge tlp={level} />
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <p className="text-xs text-muted-foreground">{strings.tlp[tlp]}</p>
                </div>
              )}
              {shown === "misp" && (
                <div className="grid gap-1.5">
                  <Label htmlFor="share-ticket">
                    {strings.report.noteTicket}{" "}
                    <span className="font-normal text-muted-foreground">({strings.report.optional})</span>
                  </Label>
                  <Input
                    id="share-ticket"
                    value={ticket}
                    maxLength={120}
                    onChange={(e) => setTicket(e.target.value)}
                    placeholder={strings.report.noteTicketPlaceholder}
                  />
                </div>
              )}
              {error && (
                <p role="alert" className="text-sm text-destructive">
                  {error}
                </p>
              )}
            </div>
          )}

          <DialogFooter>
            {result ? (
              <Button type="button" variant="outline" onClick={onClose}>
                {strings.actions.close}
              </Button>
            ) : (
              <>
                <Button type="button" variant="outline" onClick={onClose}>
                  {strings.actions.cancel}
                </Button>
                <Button type="submit" disabled={sending}>
                  {sending ? <Spinner /> : <SendIcon />}
                  {enabled === false ? strings.report.shareBuildPreview : strings.report.shareSend(name)}
                </Button>
              </>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
