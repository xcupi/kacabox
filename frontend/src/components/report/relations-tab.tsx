"use client";

import * as React from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { ShareIcon } from "lucide-react";

import { Panel, PanelContent, PanelDescription, PanelHeader, PanelTitle, VerdictDot } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Empty, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import type { GraphNode, SampleOverview } from "@/lib/api";
import { nodeHref } from "@/lib/report";

import { GRAPH_KIND_ICON, GRAPH_KIND_ORDER, graphKind, type GraphKind } from "./graph-kinds";

const LIST_PREVIEW = 10;

function NodeGroup({ kind, items }: { kind: GraphKind; items: GraphNode[] }) {
  const [expanded, setExpanded] = React.useState(false);
  const Icon = GRAPH_KIND_ICON[kind];
  const shown = expanded ? items : items.slice(0, LIST_PREVIEW);
  return (
    <div className="min-w-0">
      <h4 className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-foreground">
        <Icon className="size-3.5 text-muted-foreground" aria-hidden />
        {strings.report.nodeKinds[kind]}
        <span className="font-normal text-muted-foreground">· {items.length}</span>
      </h4>
      <ul className="space-y-0.5">
        {shown.map((node) => {
          const href = nodeHref(node);
          const verdict = typeof node.metadata.verdict === "string" ? node.metadata.verdict : null;
          const content = (
            <>
              {verdict && <VerdictDot verdict={verdict} />}
              <span className="truncate font-mono text-xs">{node.label}</span>
            </>
          );
          return (
            <li key={node.id}>
              {href ? (
                <Link
                  href={href}
                  title={`${href.startsWith("/sample/") ? strings.report.openReport : strings.report.searchValue}: ${node.label}`}
                  className="flex min-w-0 items-center gap-2 rounded px-1.5 py-1 text-foreground/90 outline-none hover:bg-white/[0.04] hover:text-primary focus-visible:ring-2 focus-visible:ring-ring/60"
                >
                  {content}
                </Link>
              ) : (
                <span className="flex min-w-0 items-center gap-2 px-1.5 py-1 text-foreground/90">{content}</span>
              )}
            </li>
          );
        })}
      </ul>
      {items.length > LIST_PREVIEW && (
        <Button
          variant="ghost"
          size="xs"
          className="mt-1 text-muted-foreground"
          aria-expanded={expanded}
          onClick={() => setExpanded((v) => !v)}
        >
          {expanded ? strings.report.showFewer : strings.report.showAll(items.length)}
        </Button>
      )}
    </div>
  );
}

// The graph library is only downloaded when this tab opens.
const IntelGraph = dynamic(() => import("./intel-graph").then((m) => m.IntelGraph), {
  ssr: false,
  loading: () => <Skeleton className="h-[26rem] w-full rounded-lg sm:h-[34rem]" />,
});

export function RelationsTab({ data }: { data: SampleOverview }) {
  const { nodes, edges } = data.intel_graph;
  const others = nodes.filter((n) => n.node_type !== "root_sample");
  const groups = GRAPH_KIND_ORDER.map((kind) => ({
    kind,
    items: others.filter((n) => graphKind(n.node_type) === kind),
  })).filter((g) => g.items.length > 0);

  return (
    <Panel aria-labelledby="relations-title">
      <PanelHeader>
        <div className="min-w-0">
          <PanelTitle id="relations-title">
            <ShareIcon aria-hidden /> {strings.report.relationsTitle}
            <span className="font-normal text-muted-foreground">· {others.length}</span>
          </PanelTitle>
          <PanelDescription>{strings.report.relationsHint}</PanelDescription>
        </div>
      </PanelHeader>
      <PanelContent className="space-y-5">
        {others.length === 0 ? (
          <Empty className="py-10">
            <EmptyHeader>
              <EmptyMedia variant="icon">
                <ShareIcon />
              </EmptyMedia>
              <EmptyTitle>{strings.report.relationsEmpty}</EmptyTitle>
            </EmptyHeader>
          </Empty>
        ) : (
          <>
            <IntelGraph key={data.sha256} nodes={nodes} edges={edges} className="h-[26rem] sm:h-[34rem]" />

            <section aria-labelledby="relations-list-title">
              <h3
                id="relations-list-title"
                className="mb-3 text-xs font-medium tracking-wide text-muted-foreground uppercase"
              >
                {strings.report.nodesList}
              </h3>
              <div className="grid gap-x-6 gap-y-4 md:grid-cols-2 xl:grid-cols-3">
                {groups.map(({ kind, items }) => (
                  <NodeGroup key={kind} kind={kind} items={items} />
                ))}
              </div>
            </section>
          </>
        )}
      </PanelContent>
    </Panel>
  );
}
