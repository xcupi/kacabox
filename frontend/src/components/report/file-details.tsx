import { FileIcon } from "lucide-react";

import { Panel, PanelContent, PanelHeader, PanelTitle, SampleTags } from "@/components/kb";
import { strings } from "@/content/strings";
import type { SampleOverview } from "@/lib/api";
import { formatBytes, formatNumber, formatRelativeTime, formatTimestamp } from "@/lib/format";
import { cn } from "@/lib/utils";

/** QuickScan flags entropy of 7.5 or more (on 1 KB+) as packed or encrypted content. */
const HIGH_ENTROPY = 7.5;

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-3">
      <dt className="pt-0.5 text-xs text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-sm text-foreground">{children}</dd>
    </div>
  );
}

export function FileDetails({ data }: { data: SampleOverview }) {
  const now = new Date();
  const entropy = Number(data.entropy) || 0;
  const high = entropy >= HIGH_ENTROPY;

  return (
    <Panel aria-labelledby="file-details-title">
      <PanelHeader>
        <PanelTitle id="file-details-title">
          <FileIcon aria-hidden /> {strings.report.fileDetails}
        </PanelTitle>
      </PanelHeader>
      <PanelContent>
        <dl className="grid gap-3">
          <Row label={strings.report.fileType}>
            <span className="break-words">{data.file_type || "—"}</span>
          </Row>
          <Row label={strings.report.mimeType}>
            <span className="font-mono text-xs break-all">{data.mime_type || "—"}</span>
          </Row>
          <Row label={strings.report.size}>
            {formatBytes(data.file_size)}{" "}
            <span className="text-xs text-muted-foreground">
              ({strings.report.bytes(formatNumber(data.file_size))})
            </span>
          </Row>
          <Row label={strings.report.entropy}>
            <span className="flex items-center gap-2">
              <span className="font-mono text-xs tabular-nums">{entropy.toFixed(3)}</span>
              <span className="text-xs text-muted-foreground">/ 8</span>
              <span
                role="meter"
                aria-label={strings.report.entropy}
                aria-valuemin={0}
                aria-valuemax={8}
                aria-valuenow={Number(entropy.toFixed(3))}
                className={cn(
                  "block h-1.5 flex-1 overflow-hidden rounded-full",
                  high ? "bg-suspicious/15" : "bg-white/[0.08]",
                )}
              >
                <span
                  className={cn("block h-full rounded-full", high ? "bg-suspicious" : "bg-chart-1")}
                  style={{ width: `${Math.min(100, (entropy / 8) * 100)}%` }}
                />
              </span>
            </span>
            {high && <span className="mt-1 block text-xs text-suspicious">{strings.report.highEntropy}</span>}
          </Row>
          <Row label={strings.report.firstSeen}>
            <time dateTime={data.first_seen}>{formatTimestamp(data.first_seen)}</time>
            <span className="block text-xs text-muted-foreground">{formatRelativeTime(data.first_seen, now)}</span>
          </Row>
          <Row label={strings.report.lastAnalyzed}>
            <time dateTime={data.last_analyzed}>{formatTimestamp(data.last_analyzed)}</time>
            <span className="block text-xs text-muted-foreground">{formatRelativeTime(data.last_analyzed, now)}</span>
          </Row>
          <Row label={strings.report.tags}>
            <SampleTags family={data.malware_family} tags={data.tags} max={50} />
          </Row>
        </dl>
      </PanelContent>
    </Panel>
  );
}
