"use client";

import * as React from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { ArrowDownIcon, ArrowUpIcon, ChevronsUpDownIcon } from "lucide-react";

import { CopyButton, SampleTags, ScoreMeter, VerdictBadge } from "@/components/kb";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { strings } from "@/content/strings";
import type { SampleSummary } from "@/lib/api";
import { apiTime, formatBytes, formatRelativeTime, formatTimestamp, truncateMiddle } from "@/lib/format";
import { cn } from "@/lib/utils";
import { normalizeVerdict, SEVERITY_RANK } from "@/lib/verdict";

export type SortKey = "verdict" | "score" | "filename" | "size" | "analyzed";
export interface SortState {
  key: SortKey;
  dir: "asc" | "desc";
}

/** The API returns newest analysis first; that is the default order. */
export const DEFAULT_SORT: SortState = { key: "analyzed", dir: "desc" };

function analyzedAt(s: SampleSummary): number {
  const t = apiTime(s.last_analyzed);
  return Number.isFinite(t) ? t : 0;
}

export function sortSamples(rows: readonly SampleSummary[], sort: SortState): SampleSummary[] {
  const sign = sort.dir === "asc" ? 1 : -1;
  const compare = (a: SampleSummary, b: SampleSummary): number => {
    switch (sort.key) {
      case "verdict":
        return (
          SEVERITY_RANK[normalizeVerdict(a.verdict)] - SEVERITY_RANK[normalizeVerdict(b.verdict)] ||
          a.threat_score - b.threat_score
        );
      case "score":
        return a.threat_score - b.threat_score || analyzedAt(a) - analyzedAt(b);
      case "filename":
        return a.filename.localeCompare(b.filename, undefined, { sensitivity: "base", numeric: true });
      case "size":
        return a.file_size - b.file_size;
      case "analyzed":
        return analyzedAt(a) - analyzedAt(b);
    }
  };
  return [...rows].sort((a, b) => sign * compare(a, b));
}

const HEAD = "h-10 px-3 text-[11px] font-medium tracking-wide text-muted-foreground uppercase";

interface SortableHeadProps {
  column: SortKey;
  label: string;
  sort: SortState;
  onSortChange: (sort: SortState) => void;
  align?: "left" | "right";
  className?: string;
}

function SortableHead({ column, label, sort, onSortChange, align = "left", className }: SortableHeadProps) {
  const active = sort.key === column;
  const Icon = active ? (sort.dir === "asc" ? ArrowUpIcon : ArrowDownIcon) : ChevronsUpDownIcon;
  const next: SortState = active
    ? { key: column, dir: sort.dir === "asc" ? "desc" : "asc" }
    : { key: column, dir: column === "filename" ? "asc" : "desc" };
  return (
    <TableHead
      aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : undefined}
      className={cn(HEAD, align === "right" && "text-right", className)}
    >
      <button
        type="button"
        onClick={() => onSortChange(next)}
        title={strings.samplesPage.sortBy(label.toLowerCase())}
        className={cn(
          "-mx-1.5 inline-flex items-center gap-1 rounded px-1.5 py-1 tracking-wide uppercase outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/60",
          active && "text-foreground",
          align === "right" && "flex-row-reverse"
        )}
      >
        {label}
        <Icon className={cn("size-3.5", !active && "opacity-40")} aria-hidden />
      </button>
    </TableHead>
  );
}

interface SamplesTableProps {
  /** null while the first page loads. */
  rows: SampleSummary[] | null;
  sort: SortState;
  onSortChange: (sort: SortState) => void;
  /** Reloading with older rows still shown. */
  busy?: boolean;
}

/** Sortable table on tablets and up; stacked cards on phones. */
export function SamplesTable({ rows, sort, onSortChange, busy = false }: SamplesTableProps) {
  const router = useRouter();
  const now = new Date();
  const c = strings.samplesPage.columns;

  return (
    <div aria-busy={busy || rows === null} className={cn("transition-opacity", busy && "opacity-60")}>
      <div className="hidden md:block">
        <Table>
          <TableHeader>
            <TableRow className="border-glass-border hover:bg-transparent">
              <SortableHead column="verdict" label={c.verdict} sort={sort} onSortChange={onSortChange} className="w-32" />
              <SortableHead column="score" label={c.score} sort={sort} onSortChange={onSortChange} className="w-28" />
              <SortableHead column="filename" label={c.sample} sort={sort} onSortChange={onSortChange} />
              <TableHead className={cn(HEAD, "hidden 2xl:table-cell")}>{c.type}</TableHead>
              <TableHead className={cn(HEAD, "hidden xl:table-cell")}>{c.tags}</TableHead>
              <SortableHead
                column="size"
                label={c.size}
                sort={sort}
                onSortChange={onSortChange}
                align="right"
                className="hidden w-24 lg:table-cell"
              />
              <SortableHead
                column="analyzed"
                label={c.analyzed}
                sort={sort}
                onSortChange={onSortChange}
                align="right"
                className="w-36"
              />
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows === null
              ? Array.from({ length: 8 }, (_, i) => (
                  <TableRow key={i} className="border-white/[0.05] hover:bg-transparent">
                    <TableCell className="px-3 py-3">
                      <Skeleton className="h-6 w-24" />
                    </TableCell>
                    <TableCell className="px-3">
                      <Skeleton className="h-3 w-20" />
                    </TableCell>
                    <TableCell className="px-3">
                      <Skeleton className="mb-1.5 h-3.5 w-48" />
                      <Skeleton className="h-3 w-64" />
                    </TableCell>
                    <TableCell className="hidden px-3 2xl:table-cell">
                      <Skeleton className="h-3 w-32" />
                    </TableCell>
                    <TableCell className="hidden px-3 xl:table-cell">
                      <Skeleton className="h-5 w-36" />
                    </TableCell>
                    <TableCell className="hidden px-3 lg:table-cell">
                      <Skeleton className="ml-auto h-3 w-14" />
                    </TableCell>
                    <TableCell className="px-3">
                      <Skeleton className="ml-auto h-3 w-20" />
                    </TableCell>
                  </TableRow>
                ))
              : rows.map((s) => (
                  <TableRow
                    key={s.sha256}
                    onClick={(e) => {
                      if ((e.target as HTMLElement).closest("a, button")) return;
                      router.push(`/sample/${s.sha256}`);
                    }}
                    className="cursor-pointer border-white/[0.05] hover:bg-white/[0.03]"
                  >
                    <TableCell className="px-3 py-2.5">
                      <VerdictBadge verdict={s.verdict} />
                    </TableCell>
                    <TableCell className="px-3">
                      <ScoreMeter score={s.threat_score} verdict={s.verdict} />
                    </TableCell>
                    <TableCell className="w-full max-w-0 px-3">
                      <Link
                        href={`/sample/${s.sha256}`}
                        title={s.filename}
                        className="block truncate rounded-sm py-0.5 font-medium text-foreground outline-none hover:text-primary focus-visible:ring-2 focus-visible:ring-ring/60"
                      >
                        {s.filename}
                      </Link>
                      <span className="flex min-w-0 items-center gap-1">
                        <span className="truncate font-mono text-[11px] text-muted-foreground" title={s.sha256}>
                          {truncateMiddle(s.sha256, 12, 12)}
                        </span>
                        <CopyButton value={s.sha256} label={strings.actions.copySha256} className="shrink-0" />
                      </span>
                    </TableCell>
                    <TableCell className="hidden max-w-56 px-3 2xl:table-cell">
                      <span className="block truncate text-xs text-muted-foreground" title={s.file_type}>
                        {s.file_type || "—"}
                      </span>
                    </TableCell>
                    <TableCell className="hidden px-3 py-2 whitespace-normal xl:table-cell">
                      {/* Fixed width: the Sample column takes the remaining space and would squeeze the chips into a column. */}
                      <SampleTags family={s.malware_family} tags={s.tags} max={3} className="w-64" />
                    </TableCell>
                    <TableCell className="hidden px-3 text-right font-mono text-xs text-muted-foreground tabular-nums lg:table-cell">
                      {formatBytes(s.file_size)}
                    </TableCell>
                    <TableCell className="px-3 text-right text-xs text-muted-foreground">
                      <time dateTime={s.last_analyzed} title={formatTimestamp(s.last_analyzed)}>
                        {formatRelativeTime(s.last_analyzed, now)}
                      </time>
                    </TableCell>
                  </TableRow>
                ))}
          </TableBody>
        </Table>
      </div>

      <ul className="divide-y divide-white/[0.05] md:hidden">
        {rows === null
          ? Array.from({ length: 5 }, (_, i) => (
              <li key={i} className="space-y-2 px-4 py-3">
                <div className="flex justify-between">
                  <Skeleton className="h-6 w-28" />
                  <Skeleton className="h-3 w-16" />
                </div>
                <Skeleton className="h-3.5 w-3/5" />
                <Skeleton className="h-3 w-4/5" />
              </li>
            ))
          : rows.map((s) => (
              <li key={s.sha256}>
                <Link
                  href={`/sample/${s.sha256}`}
                  className="block px-4 py-3 outline-none hover:bg-white/[0.03] focus-visible:bg-white/[0.05] focus-visible:ring-2 focus-visible:ring-ring/60 focus-visible:ring-inset"
                >
                  <span className="flex items-center justify-between gap-3">
                    <VerdictBadge verdict={s.verdict} score={s.threat_score} />
                    <time
                      dateTime={s.last_analyzed}
                      title={formatTimestamp(s.last_analyzed)}
                      className="shrink-0 text-xs text-muted-foreground"
                    >
                      {formatRelativeTime(s.last_analyzed, now)}
                    </time>
                  </span>
                  <span className="mt-2 block truncate text-sm font-medium text-foreground">{s.filename}</span>
                  <span className="block truncate font-mono text-[11px] text-muted-foreground">
                    {truncateMiddle(s.sha256, 12, 12)}
                  </span>
                  <span className="mt-1.5 flex min-w-0 items-center gap-1.5 text-xs text-muted-foreground">
                    <span className="truncate">{s.file_type || "—"}</span>
                    <span aria-hidden>·</span>
                    <span className="shrink-0 tabular-nums">{formatBytes(s.file_size)}</span>
                  </span>
                  {(s.malware_family || s.tags.length > 0) && (
                    <SampleTags family={s.malware_family} tags={s.tags} max={4} interactive={false} className="mt-2" />
                  )}
                </Link>
              </li>
            ))}
      </ul>
    </div>
  );
}
