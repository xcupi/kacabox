"use client";

import * as React from "react";
import { CopyIcon, SearchIcon, TextQuoteIcon } from "lucide-react";
import { toast } from "sonner";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { strings } from "@/content/strings";
import { copyToClipboard } from "@/lib/clipboard";

function Highlight({ text, query }: { text: string; query: string }) {
  if (!query) return <>{text}</>;
  const lower = text.toLowerCase();
  const parts: React.ReactNode[] = [];
  let from = 0;
  let at = lower.indexOf(query, from);
  while (at !== -1) {
    if (at > from) parts.push(text.slice(from, at));
    parts.push(
      <mark key={at} className="rounded-[2px] bg-primary/25 text-foreground">
        {text.slice(at, at + query.length)}
      </mark>,
    );
    from = at + query.length;
    at = lower.indexOf(query, from);
  }
  parts.push(text.slice(from));
  return <>{parts}</>;
}

export function StringsTab({ values }: { values: string[] }) {
  const [query, setQuery] = React.useState("");
  const q = query.trim().toLowerCase();
  const visible = values
    .map((value, index) => ({ value, index }))
    .filter((s) => !q || s.value.toLowerCase().includes(q));

  async function copyVisible() {
    const ok = await copyToClipboard(visible.map((s) => s.value).join("\n"));
    if (ok) toast.success(strings.actions.copied);
  }

  return (
    <Panel aria-labelledby="strings-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="strings-title">
            <TextQuoteIcon aria-hidden /> {strings.report.stringsTitle}
            <span className="font-normal text-muted-foreground">· {values.length}</span>
          </PanelTitle>
          <PanelDescription>{strings.report.stringsHint}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-3">
        {values.length === 0 ? (
          <Empty className="py-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <TextQuoteIcon />
              </EmptyMedia>
              <EmptyTitle>{strings.report.stringsEmpty}</EmptyTitle>
            </EmptyHeader>
          </Empty>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative min-w-0 flex-1 sm:max-w-sm">
                <SearchIcon
                  className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
                  aria-hidden
                />
                <Input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder={strings.report.stringsFilter}
                  aria-label={strings.report.stringsFilter}
                  className="h-8 bg-background/40 pl-8"
                />
              </div>
              <span className="text-xs text-muted-foreground tabular-nums" aria-live="polite">
                {strings.report.showingOf(visible.length, values.length)}
              </span>
              <Button
                variant="outline"
                size="sm"
                className="ml-auto"
                onClick={() => void copyVisible()}
                disabled={visible.length === 0}
              >
                <CopyIcon /> {strings.actions.copyAll}
              </Button>
            </div>
            <ol className="max-h-[32rem] overflow-auto rounded-lg border border-white/[0.06] bg-black/25 py-2 font-mono text-xs">
              {visible.map((s) => (
                <li
                  key={s.index}
                  className="grid grid-cols-[3rem_minmax(0,1fr)] gap-3 px-3 py-0.5 hover:bg-white/[0.03]"
                >
                  <span className="text-right text-muted-foreground/70 tabular-nums select-none">{s.index + 1}</span>
                  <span className="break-all text-foreground/90">
                    <Highlight text={s.value} query={q} />
                  </span>
                </li>
              ))}
            </ol>
          </>
        )}
      </PanelContent>
    </Panel>
  );
}
