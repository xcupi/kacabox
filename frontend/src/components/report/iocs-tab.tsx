"use client";

import * as React from "react";
import Link from "next/link";
import {
  CopyIcon,
  CrosshairIcon,
  DownloadIcon,
  GlobeIcon,
  KeyRoundIcon,
  LinkIcon,
  NetworkIcon,
  SearchIcon,
  type LucideIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton, Panel, PanelDescription, PanelHeader, PanelTitle } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import type { ExtractedIocs } from "@/lib/api";
import { copyToClipboard } from "@/lib/clipboard";
import { downloadText } from "@/lib/download";
import { displayIoc, flattenIocs, type IocKind } from "@/lib/report";

const KIND: Record<IocKind, { label: string; plural: string; icon: LucideIcon }> = {
  domain: { label: strings.report.iocDomain, plural: strings.report.iocDomains, icon: GlobeIcon },
  ip: { label: strings.report.iocIp, plural: strings.report.iocIps, icon: NetworkIcon },
  url: { label: strings.report.iocUrl, plural: strings.report.iocUrls, icon: LinkIcon },
  registry: { label: strings.report.iocRegistry, plural: strings.report.iocRegistryPaths, icon: KeyRoundIcon },
};

const KINDS: IocKind[] = ["domain", "ip", "url", "registry"];

function csvCell(value: string): string {
  return /[",\n]/.test(value) ? `"${value.replace(/"/g, '""')}"` : value;
}

export function IocsTab({ iocs, sha256 }: { iocs: ExtractedIocs; sha256: string }) {
  const rows = React.useMemo(() => flattenIocs(iocs), [iocs]);
  const [kind, setKind] = React.useState<"all" | IocKind>("all");
  const [query, setQuery] = React.useState("");
  const [defanged, setDefanged] = React.useState(true);

  const q = query.trim().toLowerCase();
  const visible = rows.filter((r) => (kind === "all" || r.kind === kind) && (!q || r.value.toLowerCase().includes(q)));
  const counts = Object.fromEntries(KINDS.map((k) => [k, rows.filter((r) => r.kind === k).length])) as Record<
    IocKind,
    number
  >;

  async function copyVisible() {
    const ok = await copyToClipboard(visible.map((r) => displayIoc(r, defanged)).join("\n"));
    if (ok) toast.success(strings.report.iocsCopied(visible.length));
  }

  function downloadCsv() {
    const lines = ["type,value", ...visible.map((r) => `${r.kind},${csvCell(displayIoc(r, defanged))}`)];
    downloadText(`${lines.join("\n")}\n`, `kacabox_${sha256.slice(0, 16)}_iocs.csv`, "text/csv");
  }

  return (
    <Panel className="overflow-hidden" aria-labelledby="iocs-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="iocs-title">
            <CrosshairIcon aria-hidden /> {strings.report.iocsTitle}
            <span className="font-normal text-muted-foreground">· {rows.length}</span>
          </PanelTitle>
          <PanelDescription>{strings.report.iocsHint}</PanelDescription>
        </div>
      </PanelHeader>

      {rows.length === 0 ? (
        <Empty className="border-t border-glass-border py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <CrosshairIcon />
            </EmptyMedia>
            <EmptyTitle>{strings.empty.noIocs}</EmptyTitle>
          </EmptyHeader>
        </Empty>
      ) : (
        <>
          <div className="flex flex-col gap-3 px-5 pb-4 xl:flex-row xl:items-center xl:justify-between">
            <ToggleGroup
              type="single"
              variant="outline"
              size="sm"
              value={kind}
              onValueChange={(v) => v && setKind(v as "all" | IocKind)}
              aria-label={strings.report.iocFilter}
              className="flex-wrap"
            >
              <ToggleGroupItem value="all" className="px-2.5 text-xs">
                {strings.report.iocAll} <span className="font-mono text-muted-foreground">{rows.length}</span>
              </ToggleGroupItem>
              {KINDS.map((k) => {
                const Icon = KIND[k].icon;
                return (
                  <ToggleGroupItem key={k} value={k} disabled={counts[k] === 0} className="px-2.5 text-xs">
                    <Icon aria-hidden /> {KIND[k].plural}{" "}
                    <span className="font-mono text-muted-foreground">{counts[k]}</span>
                  </ToggleGroupItem>
                );
              })}
            </ToggleGroup>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-0 flex-1 sm:flex-none">
                <SearchIcon
                  className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
                  aria-hidden
                />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={strings.report.iocFilter}
                  aria-label={strings.report.iocFilter}
                  className="h-8 bg-background/40 pl-8 sm:w-52"
                />
              </div>
              <div className="flex items-center gap-2 px-1">
                <Switch id="ioc-defang" checked={defanged} onCheckedChange={setDefanged} />
                <Label htmlFor="ioc-defang" className="text-sm font-normal">
                  {strings.report.defangToggle}
                </Label>
              </div>
              <Button variant="outline" size="sm" onClick={() => void copyVisible()} disabled={visible.length === 0}>
                <CopyIcon /> {strings.report.copyVisible(visible.length)}
              </Button>
              <Button variant="outline" size="sm" onClick={downloadCsv} disabled={visible.length === 0}>
                <DownloadIcon /> {strings.report.downloadCsv}
              </Button>
            </div>
          </div>

          <ul
            className="divide-y divide-white/[0.05] border-t border-glass-border"
            aria-label={strings.report.iocsTitle}
          >
            {visible.map((row) => {
              const Icon = KIND[row.kind].icon;
              const shown = displayIoc(row, defanged);
              return (
                <li
                  key={`${row.kind}:${row.value}`}
                  className="flex items-center gap-3 px-5 py-2 hover:bg-white/[0.02]"
                >
                  <span className="flex w-24 shrink-0 items-center gap-1.5 text-xs text-muted-foreground">
                    <Icon className="size-3.5" aria-hidden /> {KIND[row.kind].label}
                  </span>
                  <code className="min-w-0 flex-1 font-mono text-[13px] break-all text-foreground/90">{shown}</code>
                  <CopyButton
                    value={shown}
                    label={`${strings.actions.copy} ${KIND[row.kind].label}`}
                    className="shrink-0"
                  />
                  {row.kind !== "registry" ? (
                    <Tooltip>
                      <TooltipTrigger asChild>
                        <Button variant="ghost" size="icon-xs" asChild className="shrink-0 text-muted-foreground">
                          <Link
                            href={`/samples?q=${encodeURIComponent(row.value)}`}
                            aria-label={strings.report.findRelated}
                          >
                            <SearchIcon />
                          </Link>
                        </Button>
                      </TooltipTrigger>
                      <TooltipContent>{strings.report.findRelated}</TooltipContent>
                    </Tooltip>
                  ) : (
                    <span className="size-6 shrink-0" aria-hidden />
                  )}
                </li>
              );
            })}
          </ul>
          {visible.length === 0 && (
            <Empty className="py-10">
              <EmptyHeader>
                <EmptyTitle>{strings.empty.noResults}</EmptyTitle>
                <EmptyDescription>{strings.report.iocFilter}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          )}
        </>
      )}
    </Panel>
  );
}
