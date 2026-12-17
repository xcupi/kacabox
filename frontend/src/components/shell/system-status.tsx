"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowRightIcon, GlobeIcon, TriangleAlertIcon } from "lucide-react";

import { StatusDot } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { strings } from "@/content/strings";
import { describeEgressMode } from "@/lib/egress";
import { usePublicHealth } from "@/hooks/use-public-health";
import { cn } from "@/lib/utils";

function ToggleRow({ label, enabled }: { label: string; enabled: boolean | undefined }) {
  return (
    <div className="flex items-center justify-between gap-3 py-1.5 text-sm">
      <span className="text-muted-foreground">{label}</span>
      <span className={cn("text-xs font-medium", enabled ? "text-clean" : "text-muted-foreground")}>
        {enabled === undefined ? "—" : enabled ? strings.shell.enabled : strings.shell.disabled}
      </span>
    </div>
  );
}

/**
 * Compact status control for the top bar: API reachability plus the guest
 * egress mode (with a warning when samples can reach the real internet).
 * Details come from the public GET /health endpoint.
 */
export function SystemStatus() {
  const { health, offline, loading } = usePublicHealth();
  const [open, setOpen] = React.useState(false);
  const egress = describeEgressMode(health?.network_mode);
  const apiState = offline ? "down" : loading && !health ? "connecting" : "live";
  const apiLabel = offline ? strings.shell.apiOffline : loading && !health ? strings.shell.apiChecking : strings.shell.apiOnline;

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          size="sm"
          className="gap-2 px-2.5"
          // Starts with the visible egress label so speech users can say what they see (WCAG 2.5.3).
          aria-label={health ? `${egress.short}, ${strings.shell.systemStatus}: ${apiLabel}` : `${strings.shell.systemStatus}: ${apiLabel}`}
        >
          <StatusDot status={apiState} pulse={false} />
          {health && (
            <span className="flex items-center gap-1.5 text-xs">
              <GlobeIcon className={cn("size-3.5", egress.realInternet ? "text-suspicious" : "text-clean")} aria-hidden />
              <span className="hidden text-muted-foreground lg:inline">{egress.short}</span>
            </span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 p-0" aria-labelledby="system-status-title">
        <div className="flex items-center justify-between border-b border-glass-border px-4 py-3">
          <span id="system-status-title" className="text-sm font-semibold">
            {strings.shell.systemStatus}
          </span>
          <StatusDot status={apiState} label={apiLabel} pulse={false} />
        </div>

        {health ? (
          <div className="space-y-3 px-4 py-3">
            <div className="space-y-1">
              <div className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                {strings.shell.egress}
              </div>
              <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                <GlobeIcon className={cn("size-4", egress.realInternet ? "text-suspicious" : "text-clean")} aria-hidden />
                {egress.label}
              </div>
              <p className="text-xs text-muted-foreground">{egress.description}</p>
              {egress.realInternet ? (
                <p className="flex items-start gap-1.5 rounded-md border border-suspicious/30 bg-suspicious/10 px-2 py-1.5 text-xs text-suspicious">
                  <TriangleAlertIcon className="mt-px size-3.5 shrink-0" aria-hidden />
                  {strings.shell.realInternetWarning}
                </p>
              ) : (
                <p className="text-xs text-clean">{strings.shell.offlineOnly}</p>
              )}
            </div>
            <div className="border-t border-glass-border pt-2">
              <ToggleRow label={strings.shell.batchSandbox} enabled={health.cape_enabled} />
              <ToggleRow label="OpenCTI" enabled={health.integrations?.opencti} />
              <ToggleRow label="MISP" enabled={health.integrations?.misp} />
              <ToggleRow label="ELK" enabled={health.integrations?.elk} />
            </div>
            <p className="text-[11px] text-muted-foreground">{strings.shell.configNote}</p>
            <Button asChild variant="outline" size="sm" className="w-full">
              <Link href="/system" onClick={() => setOpen(false)}>
                {strings.shell.openSystemHealth} <ArrowRightIcon />
              </Link>
            </Button>
          </div>
        ) : (
          <p className="px-4 py-3 text-sm text-muted-foreground">
            {offline ? strings.errors.network : strings.shell.apiChecking}
          </p>
        )}
      </PopoverContent>
    </Popover>
  );
}
