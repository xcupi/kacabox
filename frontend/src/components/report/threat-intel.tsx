import { RadarIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, StatusDot } from "@/components/kb";
import { strings } from "@/content/strings";
import type { SampleOverview, TiLookup } from "@/lib/api";

function text(value: unknown): string | null {
  if (value === null || value === undefined || value === "") return null;
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export function describeMatch(match: Record<string, unknown>): { title: string; detail: string | null } {
  // OpenCTI observable
  if ("observable_value" in match || "entity_type" in match) {
    const labels = Array.isArray(match.objectLabel)
      ? (match.objectLabel as Array<{ value?: string }>)
          .map((l) => l.value)
          .filter(Boolean)
          .join(", ")
      : null;
    const score = text(match.x_opencti_score);
    return {
      title: [text(match.entity_type), text(match.observable_value)].filter(Boolean).join(" · ") || "Observable",
      detail: [score ? `score ${score}` : null, labels].filter(Boolean).join(" · ") || null,
    };
  }
  // MISP attribute
  return {
    title:
      [match.event_id ? `Event #${text(match.event_id)}` : null, text(match.category), text(match.type)]
        .filter(Boolean)
        .join(" · ") || "Attribute",
    detail: text(match.comment),
  };
}

function Lookup({ name, lookup }: { name: string; lookup: TiLookup | undefined }) {
  const matches = lookup?.matches ?? [];
  let status: React.ReactNode;
  if (!lookup || lookup.enabled === false) status = <StatusDot status="idle" label={strings.report.notConfigured} />;
  else if (lookup.error) status = <StatusDot status="down" label={strings.report.lookupFailed} />;
  else if (matches.length === 0) status = <StatusDot status="live" pulse={false} label={strings.report.noMatch} />;
  else status = <StatusDot status="warning" label={strings.report.matches(matches.length)} />;

  return (
    <div className="rounded-lg border border-white/[0.06] bg-white/[0.02] p-3">
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm font-medium text-foreground">{name}</span>
        {status}
      </div>
      {lookup?.error && <p className="mt-2 text-xs break-words text-muted-foreground">{lookup.error}</p>}
      {matches.length > 0 && (
        <ul className="mt-2 space-y-1.5">
          {matches.slice(0, 10).map((match, i) => {
            const { title, detail } = describeMatch(match);
            return (
              <li key={i} className="text-xs">
                <span className="font-mono break-all text-foreground">{title}</span>
                {detail && <span className="block text-muted-foreground">{detail}</span>}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

export function ThreatIntelPanel({ data }: { data: SampleOverview }) {
  const ti = data.ti_enrichment ?? {};
  return (
    <Panel aria-labelledby="threat-intel-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="threat-intel-title">
            <RadarIcon aria-hidden /> {strings.report.threatIntel}
          </PanelTitle>
          <PanelDescription>{strings.report.threatIntelHint}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-2.5">
        <Lookup name="OpenCTI" lookup={ti.opencti} />
        <Lookup name="MISP" lookup={ti.misp} />
      </PanelContent>
    </Panel>
  );
}
