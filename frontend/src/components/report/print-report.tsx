"use client";

import * as React from "react";
import Link from "next/link";
import { ArrowLeftIcon, PrinterIcon, RotateCwIcon, ServerCrashIcon } from "lucide-react";

import { BrandMark, normalizeTlp, TLP_LEVELS, TlpBadge, type TlpLevel } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { strings } from "@/content/strings";
import { activeAnalyzers, extractHighlights } from "@/lib/analyzers";
import { apiFetch, type AnalysisRun, type SampleOverview } from "@/lib/api";
import { describeTechnique, tacticOrder } from "@/lib/attack";
import { apiTime, formatBytes, formatDateTime, formatDuration } from "@/lib/format";
import { defang } from "@/lib/ioc";
import { explainVerdict, groupIndicators, OS_PROFILES, RUN_NETWORKS } from "@/lib/report";
import { useSession } from "@/lib/session";
import { normalizeSeverity, normalizeVerdict, type Severity, type Verdict } from "@/lib/verdict";
import { cn } from "@/lib/utils";

import { describeMatch } from "./threat-intel";

const P = strings.print;
const R = strings.report;
const MAX_RUNS = 20;
const MAX_STRINGS = 200;

const SEVERITY_TEXT: Record<Severity, string> = {
  malicious: "text-malicious",
  suspicious: "text-suspicious",
  info: "text-info",
};
const VERDICT_TEXT: Record<Verdict, string> = {
  malicious: "text-malicious",
  suspicious: "text-suspicious",
  clean: "text-clean",
  unknown: "text-unknown",
};

/** Only plain characters go into the @page margin text (it is CSS, not HTML). */
function cssText(value: string): string {
  return value.replace(/[^\w .()[\]+:-]/g, "").slice(0, 60);
}

/**
 * Printable sample report (/sample/{sha256}/print): every section of the
 * report on white paper, the chosen TLP marking on each page, and network
 * IOCs defanged by default. Uses the same GET /samples/{sha256}/overview.
 */
export function PrintReport({ sha256 }: { sha256: string }) {
  const { user } = useSession();
  const [data, setData] = React.useState<SampleOverview | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [tlp, setTlp] = React.useState<TlpLevel>("TLP:AMBER");
  const [defanged, setDefanged] = React.useState(true);
  const [withStrings, setWithStrings] = React.useState(true);
  const [generatedAt] = React.useState(() => new Date());

  const load = React.useCallback(async () => {
    setError(null);
    try {
      setData(await apiFetch<SampleOverview>(`/api/v1/samples/${encodeURIComponent(sha256)}/overview`));
    } catch (err) {
      setError(err instanceof Error ? err.message : R.loadError);
    }
  }, [sha256]);

  React.useEffect(() => {
    void load();
  }, [load]);

  React.useEffect(() => {
    if (data) document.title = `${data.filename} — ${P.pageTitle} — KacaBox`;
  }, [data]);

  if (error && !data) {
    return (
      <div className="mx-auto max-w-xl px-4 py-16">
        <Empty className="glass rounded-xl border border-glass-border py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <ServerCrashIcon />
            </EmptyMedia>
            <EmptyTitle>{R.loadError}</EmptyTitle>
            <EmptyDescription>{error}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent className="flex-row justify-center">
            <Button variant="outline" asChild>
              <Link href={`/sample/${sha256}`}>
                <ArrowLeftIcon /> {P.back}
              </Link>
            </Button>
            <Button onClick={() => void load()}>
              <RotateCwIcon /> {strings.actions.retry}
            </Button>
          </EmptyContent>
        </Empty>
      </div>
    );
  }

  return (
    <div className="pb-10 print:pb-0">
      <Toolbar
        sha256={sha256}
        tlp={tlp}
        onTlp={setTlp}
        defanged={defanged}
        onDefanged={setDefanged}
        withStrings={withStrings}
        onWithStrings={setWithStrings}
        ready={data !== null}
      />
      <article
        aria-busy={data === null}
        aria-label={data ? undefined : P.loading}
        className="kb-paper mx-auto mt-6 w-[calc(100%-2rem)] max-w-[210mm] rounded-md p-6 text-[13px] leading-relaxed shadow-2xl sm:p-[14mm] print:m-0 print:w-full print:max-w-none print:rounded-none print:p-0 print:text-[10.5pt] print:shadow-none"
        data-testid="print-report"
      >
        {data ? (
          <ReportBody
            data={data}
            tlp={tlp}
            defanged={defanged}
            withStrings={withStrings}
            generatedAt={generatedAt}
            author={user?.email ?? "—"}
          />
        ) : (
          <div className="space-y-4">
            <Skeleton className="h-6 w-48 bg-muted" />
            <Skeleton className="h-8 w-3/4 bg-muted" />
            <Skeleton className="h-40 w-full bg-muted" />
            <Skeleton className="h-64 w-full bg-muted" />
          </div>
        )}
      </article>
      {data && <PageMarks tlp={tlp} filename={data.filename} />}
    </div>
  );
}

function Toolbar({
  sha256,
  tlp,
  onTlp,
  defanged,
  onDefanged,
  withStrings,
  onWithStrings,
  ready,
}: {
  sha256: string;
  tlp: TlpLevel;
  onTlp: (tlp: TlpLevel) => void;
  defanged: boolean;
  onDefanged: (on: boolean) => void;
  withStrings: boolean;
  onWithStrings: (on: boolean) => void;
  ready: boolean;
}) {
  return (
    <div
      role="region"
      aria-label={P.toolbarLabel}
      className="glass sticky top-0 z-20 border-b border-glass-border print:hidden"
    >
      <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-5 gap-y-3 px-4 py-3">
        <Button variant="ghost" size="sm" asChild className="-ml-2">
          <Link href={`/sample/${sha256}`}>
            <ArrowLeftIcon /> {P.back}
          </Link>
        </Button>
        <div className="flex items-center gap-2">
          <Label htmlFor="print-tlp" className="text-xs text-muted-foreground">
            {P.marking}
          </Label>
          <Select value={tlp} onValueChange={(v) => onTlp(normalizeTlp(v))}>
            <SelectTrigger id="print-tlp" size="sm" className="w-40" data-testid="print-tlp">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {TLP_LEVELS.map((level) => (
                <SelectItem key={level} value={level}>
                  {level}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="flex items-center gap-2">
          <Switch id="print-defang" checked={defanged} onCheckedChange={onDefanged} />
          <Label htmlFor="print-defang" className="text-xs">
            {P.defang}
          </Label>
        </div>
        <div className="flex items-center gap-2">
          <Switch id="print-strings" checked={withStrings} onCheckedChange={onWithStrings} />
          <Label htmlFor="print-strings" className="text-xs">
            {P.includeStrings}
          </Label>
        </div>
        <Button size="sm" className="ml-auto" onClick={() => window.print()} disabled={!ready}>
          <PrinterIcon /> {P.print}
        </Button>
      </div>
    </div>
  );
}

/** Running header and footer on every printed page (CSS margin boxes; ignored where unsupported). */
function PageMarks({ tlp, filename }: { tlp: TlpLevel; filename: string }) {
  const mark = cssText(tlp);
  const name = cssText(filename);
  const css = `@page {
  @top-left { content: "KacaBox · ${name}"; font: 8pt ui-sans-serif, system-ui, sans-serif; color: #4a4f58; }
  @top-right { content: "${mark}"; font: bold 9pt ui-monospace, monospace; color: #000; }
  @bottom-left { content: "${mark}"; font: bold 9pt ui-monospace, monospace; color: #000; }
  @bottom-right { content: "${P.page} " counter(page) " ${P.of} " counter(pages); font: 8pt ui-sans-serif, system-ui, sans-serif; color: #4a4f58; }
}`;
  return <style data-testid="print-page-marks">{css}</style>;
}

function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section aria-labelledby={`print-${id}`} className="mt-7 first:mt-0">
      <h2
        id={`print-${id}`}
        className="mb-2 border-b border-border pb-1 text-[15px] font-semibold tracking-tight break-after-avoid print:text-[12pt]"
      >
        {title}
      </h2>
      {children}
    </section>
  );
}

/** Tables scroll sideways on narrow screens; on paper they use the full page width. */
function Scroll({ children }: { children: React.ReactNode }) {
  return <div className="relative overflow-x-auto print:overflow-visible">{children}</div>;
}

function Table({ head, children, caption }: { head: string[]; children: React.ReactNode; caption?: string }) {
  return (
    <Scroll>
      <table className="w-full border-collapse text-left text-[12px] print:text-[9.5pt]">
        {caption && <caption className="sr-only">{caption}</caption>}
        <thead>
          <tr className="border-b border-border text-muted-foreground">
            {head.map((h) => (
              <th key={h} scope="col" className="py-1.5 pr-3 font-medium last:pr-0">
                {h}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </Scroll>
  );
}

function Row({ children }: { children: React.ReactNode }) {
  return <tr className="break-inside-avoid border-b border-border/70 align-top last:border-0">{children}</tr>;
}

function Cell({ children, className }: { children: React.ReactNode; className?: string }) {
  return <td className={cn("py-1.5 pr-3 last:pr-0", className)}>{children}</td>;
}

function KeyValue({ rows }: { rows: Array<[string, React.ReactNode]> }) {
  return (
    <Scroll>
      <table className="w-full border-collapse text-[12px] print:text-[9.5pt]">
        <tbody>
          {rows.map(([k, v]) => (
            <tr key={k} className="break-inside-avoid border-b border-border/70 align-top last:border-0">
              <th scope="row" className="w-40 py-1.5 pr-3 text-left font-medium text-muted-foreground">
                {k}
              </th>
              <td className="py-1.5 wrap-anywhere">{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Scroll>
  );
}

function None({ children = P.noneFound }: { children?: React.ReactNode }) {
  return <p className="text-muted-foreground">{children}</p>;
}

function ReportBody({
  data,
  tlp,
  defanged,
  withStrings,
  generatedAt,
  author,
}: {
  data: SampleOverview;
  tlp: TlpLevel;
  defanged: boolean;
  withStrings: boolean;
  generatedAt: Date;
  author: string;
}) {
  const explanation = React.useMemo(() => explainVerdict(data), [data]);
  const verdict = normalizeVerdict(data.verdict);
  const groups = groupIndicators(data.indicators);
  const net = (v: string) => (defanged ? defang(v) : v);
  const iocs = data.extracted_iocs ?? {};
  const iocGroups = [
    { title: P.iocDomains, values: (iocs.domains ?? []).map(net) },
    { title: P.iocIps, values: (iocs.ips ?? []).map(net) },
    { title: P.iocUrls, values: (iocs.urls ?? []).map(net) },
    { title: P.iocRegistry, values: iocs.registry_paths ?? [] },
  ];
  const iocTotal = iocGroups.reduce((n, g) => n + g.values.length, 0);
  const attack = [...data.mitre_attack].sort(
    (a, b) => tacticOrder(a.tactic) - tacticOrder(b.tactic) || a.technique_id.localeCompare(b.technique_id),
  );
  const related = data.intel_graph.nodes.filter((n) => n.node_type !== "root_sample");
  const analyzers = activeAnalyzers(data.static_metadata ?? {});
  const runs = [...data.runs].sort((a, b) => apiTime(b.started_at) - apiTime(a.started_at));
  const lookups = (["opencti", "misp"] as const)
    .map((key) => ({ key, name: key === "opencti" ? "OpenCTI" : "MISP", lookup: data.ti_enrichment?.[key] }))
    .filter((l) => l.lookup && l.lookup.enabled !== false);
  const allStrings = iocs.interesting_strings ?? [];
  const clamav = (data.static_metadata?.clamav ?? null) as { enabled?: boolean; infected?: boolean; signature?: string | null } | null;

  return (
    <>
      <header className="mb-6 border-b-2 border-foreground pb-4">
        <div className="flex items-start justify-between gap-4">
          <div className="flex items-center gap-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
            <BrandMark className="size-6" />
            KacaBox · {P.heading}
          </div>
          <TlpBadge tlp={tlp} className="border-black" />
        </div>
        <h1 className="mt-4 text-2xl font-semibold tracking-tight break-all print:text-[18pt]">{data.filename}</h1>
        <p className="mt-1 text-sm">
          <span className={cn("font-semibold", VERDICT_TEXT[verdict])}>
            {P.verdictLine(strings.verdict[verdict], explanation.score)}
          </span>
          <span className="text-muted-foreground">
            {" · "}
            {data.file_type || "—"} · {formatBytes(data.file_size)}
          </span>
        </p>
        <p className="mt-2 text-xs text-muted-foreground">
          {P.generated(formatDateTime(generatedAt), author)} · {P.reportId(data.sha256.slice(0, 12))}
        </p>
        <p className="mt-1 text-xs text-muted-foreground">
          <span className="font-mono font-semibold text-foreground">{tlp}</span> — {strings.tlp[tlp]}
        </p>
      </header>

      <Section id="summary" title={P.summary}>
        <p className="mb-2">{explanation.sentence}</p>
        <KeyValue
          rows={[
            [P.family, data.malware_family || "—"],
            [P.tags, data.tags.length > 0 ? data.tags.join(", ") : "—"],
            [P.firstSeen, formatDateTime(data.first_seen)],
            [P.lastAnalyzed, formatDateTime(data.last_analyzed)],
          ]}
        />
      </Section>

      <Section id="identification" title={P.identification}>
        <KeyValue
          rows={[
            [P.filename, data.filename],
            [R.size, `${formatBytes(data.file_size)} (${data.file_size.toLocaleString("en")} bytes)`],
            [P.fileType, data.file_type || "—"],
            [P.mimeType, data.mime_type || "—"],
            [R.entropy, String(data.entropy)],
            ["SHA-256", <span key="sha256" className="font-mono">{data.sha256}</span>],
            ["SHA-1", <span key="sha1" className="font-mono">{data.sha1}</span>],
            ["MD5", <span key="md5" className="font-mono">{data.md5}</span>],
            ["Imphash", <span key="imphash" className="font-mono">{data.imphash || "—"}</span>],
            [
              P.clamav,
              !clamav?.enabled ? P.clamavOff : clamav.infected ? (clamav.signature ?? "—") : P.clamavClean,
            ],
          ]}
        />
      </Section>

      <Section id="why" title={P.why}>
        <ul className="mb-2 grid gap-1 sm:grid-cols-3 print:grid-cols-3">
          {explanation.contributions.map((c) => (
            <li key={c.severity} className="rounded border border-border px-2 py-1.5">
              <span className={cn("font-semibold", SEVERITY_TEXT[c.severity])}>{strings.severity[c.severity]}</span>
              <span className="block text-xs text-muted-foreground">{P.contribution(c.count, c.weight)}</span>
            </li>
          ))}
        </ul>
        <p className="text-xs text-muted-foreground">{P.thresholds}</p>
      </Section>

      <Section id="indicators" title={`${P.indicators} (${data.indicators.length})`}>
        {data.indicators.length === 0 ? (
          <None />
        ) : (
          <Table head={[P.colSeverity, P.colIndicator, P.colSource, P.colTechnique, P.colWeight]}>
            {groups.flatMap((g) =>
              g.items.map((ind) => {
                const sev = normalizeSeverity(ind.severity);
                const tech = ind.mitre_technique ? describeTechnique(ind.mitre_technique) : null;
                return (
                  <Row key={ind.id}>
                    <Cell className={cn("font-semibold whitespace-nowrap", SEVERITY_TEXT[sev])}>
                      {strings.severity[sev]}
                    </Cell>
                    <Cell>
                      <span className="font-medium break-words">{ind.title}</span>
                      {ind.description && (
                        <span className="block text-xs text-muted-foreground">{ind.description}</span>
                      )}
                    </Cell>
                    <Cell className="text-xs whitespace-nowrap">
                      {[ind.category, ind.source].filter(Boolean).join(" · ") || "—"}
                    </Cell>
                    <Cell className="font-mono text-xs whitespace-nowrap">{tech?.id ?? "—"}</Cell>
                    <Cell className="text-right font-mono tabular-nums">+{ind.score_weight}</Cell>
                  </Row>
                );
              }),
            )}
          </Table>
        )}
      </Section>

      <Section id="iocs" title={`${P.iocs} (${iocTotal})`}>
        <p className="mb-2 text-xs text-muted-foreground">{defanged ? P.defangedNote : P.liveNote}</p>
        {iocTotal === 0 ? (
          <None />
        ) : (
          <div className="grid gap-3">
            {iocGroups
              .filter((g) => g.values.length > 0)
              .map((g) => (
                <div key={g.title} className="break-inside-avoid">
                  <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                    {g.title} ({g.values.length})
                  </h3>
                  <ul className="mt-1 grid gap-0.5 font-mono text-[11.5px] print:text-[9pt]">
                    {g.values.map((v) => (
                      <li key={v} className="break-all">
                        {v}
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
          </div>
        )}
      </Section>

      <Section id="attack" title={`${P.attack} (${attack.length})`}>
        {attack.length === 0 ? (
          <None />
        ) : (
          <Table head={[P.colTactic, P.colId, P.colName, P.colLinked]}>
            {attack.map((m) => {
              const info = describeTechnique(m.technique_id);
              return (
                <Row key={`${m.tactic}-${m.technique_id}`}>
                  <Cell className="whitespace-nowrap">{m.tactic}</Cell>
                  <Cell className="font-mono text-xs whitespace-nowrap">{info.id}</Cell>
                  <Cell>{info.name ?? "—"}</Cell>
                  <Cell className="text-xs text-muted-foreground">{m.indicators.join("; ") || "—"}</Cell>
                </Row>
              );
            })}
          </Table>
        )}
      </Section>

      <Section id="intel" title={P.intel}>
        {lookups.length === 0 ? (
          <None>{P.intelNone}</None>
        ) : (
          <div className="grid gap-2">
            {lookups.map(({ key, name, lookup }) => (
              <div key={key} className="break-inside-avoid">
                <h3 className="font-medium">{name}</h3>
                {lookup?.error ? (
                  <p className="text-xs text-muted-foreground">{lookup.error}</p>
                ) : (lookup?.matches ?? []).length === 0 ? (
                  <p className="text-xs text-muted-foreground">{R.noMatch}</p>
                ) : (
                  <ul className="text-xs">
                    {(lookup?.matches ?? []).slice(0, 20).map((match, i) => {
                      const { title, detail } = describeMatch(match);
                      return (
                        <li key={i} className="break-all">
                          {title}
                          {detail && <span className="text-muted-foreground"> · {detail}</span>}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            ))}
          </div>
        )}
      </Section>

      <Section id="related" title={`${P.related} (${related.length})`}>
        {related.length === 0 ? (
          <None />
        ) : (
          <ul className="grid gap-0.5 text-[12px] sm:grid-cols-2 print:grid-cols-2 print:text-[9.5pt]">
            {related.map((n) => {
              const kind = R.nodeKinds[n.node_type as keyof typeof R.nodeKinds] ?? n.node_type;
              const label = ["domain", "ip", "url"].includes(n.node_type) ? net(n.label) : n.label;
              return (
                <li key={n.id} className="break-all">
                  <span className="text-muted-foreground">{kind}: </span>
                  {label}
                </li>
              );
            })}
          </ul>
        )}
      </Section>

      <Section id="analyzers" title={`${P.analyzers} (${analyzers.length})`}>
        {analyzers.length === 0 ? (
          <None />
        ) : (
          <div className="grid gap-3">
            {analyzers.map((a) => {
              const highlights = extractHighlights(a.payload);
              return (
                <div key={a.key} className="break-inside-avoid">
                  <h3 className="font-medium">
                    {a.label} <span className="font-mono text-xs text-muted-foreground">{a.key}</span>
                  </h3>
                  {highlights.length > 0 && (
                    <dl className="mt-1 grid gap-x-3 gap-y-0.5 font-mono text-[11px] sm:grid-cols-[12rem_minmax(0,1fr)] print:grid-cols-[38mm_minmax(0,1fr)] print:text-[8.5pt]">
                      {highlights.map((h) => (
                        <React.Fragment key={h.key}>
                          <dt className="truncate text-muted-foreground">{h.key}</dt>
                          <dd className="break-all">{h.value}</dd>
                        </React.Fragment>
                      ))}
                    </dl>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </Section>

      <Section id="runs" title={`${P.runs} (${runs.length})`}>
        {runs.length === 0 ? (
          <None />
        ) : (
          <>
            {runs.length > MAX_RUNS && (
              <p className="mb-1 text-xs text-muted-foreground">{P.runsShown(MAX_RUNS, runs.length)}</p>
            )}
            <Table head={[P.colRun, P.colMode, P.colOs, P.colNetwork, P.colStatus, P.colStarted, P.colDuration]}>
              {runs.slice(0, MAX_RUNS).map((run) => (
                <RunRow key={run.id} run={run} />
              ))}
            </Table>
          </>
        )}
      </Section>

      <Section id="notes" title={`${P.notes} (${data.notes.length})`}>
        {data.notes.length === 0 ? (
          <None />
        ) : (
          <ol className="grid gap-3">
            {data.notes.map((note) => (
              <li key={note.id} className="break-inside-avoid rounded border border-border p-2.5">
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <TlpBadge tlp={note.tlp} className="h-5 border-black text-[10px]" />
                  {note.ticket_ref && <span className="font-mono text-foreground">{note.ticket_ref}</span>}
                  <span>{P.noteMeta(note.author_email, formatDateTime(note.created_at))}</span>
                </div>
                <p className="mt-1.5 break-words whitespace-pre-wrap">{note.content}</p>
              </li>
            ))}
          </ol>
        )}
      </Section>

      {withStrings && (
        <Section id="strings" title={P.strings}>
          {allStrings.length === 0 ? (
            <None />
          ) : (
            <>
              <p className="mb-1 text-xs text-muted-foreground">
                {P.stringsShown(Math.min(MAX_STRINGS, allStrings.length), allStrings.length)}
              </p>
              <ol className="grid gap-0.5 font-mono text-[11px] print:text-[8.5pt]">
                {allStrings.slice(0, MAX_STRINGS).map((value, i) => (
                  <li key={i} className="break-all">
                    {defanged ? defang(value) : value}
                  </li>
                ))}
              </ol>
            </>
          )}
        </Section>
      )}

      <footer className="mt-8 flex items-center justify-between gap-3 border-t-2 border-foreground pt-2 text-xs text-muted-foreground">
        <span>{P.end}</span>
        <span className="font-mono font-semibold text-foreground">{tlp}</span>
      </footer>
    </>
  );
}

function RunRow({ run }: { run: AnalysisRun }) {
  const mode = run.execution_mode === "batch" ? R.modeBatch : run.stage === "dynamic" ? R.modeInteractive : R.stageStatic;
  return (
    <Row>
      <Cell className="font-mono text-xs whitespace-nowrap">{run.id.slice(0, 8)}</Cell>
      <Cell className="whitespace-nowrap">{mode}</Cell>
      <Cell className="whitespace-nowrap">{OS_PROFILES[run.os_profile] ?? run.os_profile}</Cell>
      <Cell>{RUN_NETWORKS[run.network_mode] ?? run.network_mode}</Cell>
      <Cell className="whitespace-nowrap capitalize">{run.status}</Cell>
      <Cell className="whitespace-nowrap">{formatDateTime(run.started_at)}</Cell>
      <Cell className="whitespace-nowrap tabular-nums">{formatDuration(run.duration_sec)}</Cell>
    </Row>
  );
}
