"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  Background,
  BackgroundVariant,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";

import { strings } from "@/content/strings";
import type { GraphEdge, GraphNode } from "@/lib/api";
import { nodeHref } from "@/lib/report";
import { cn } from "@/lib/utils";
import { normalizeVerdict, TONE_CLASSES, type Verdict } from "@/lib/verdict";

import { GRAPH_KIND_ICON, graphKind, type GraphKind } from "./graph-kinds";

interface KbNodeData extends Record<string, unknown> {
  label: string;
  kind: GraphKind;
  verdict: Verdict | null;
  href: string | null;
  /** A "+N more" placeholder for nodes left out of the drawing. */
  folded?: boolean;
}

type KbNode = Node<KbNodeData, "kb">;

/** Both handles sit at the node center so straight edges run center to center. */
const HANDLE =
  "!pointer-events-none !absolute !top-1/2 !left-1/2 !h-px !min-h-0 !w-px !min-w-0 !-translate-x-1/2 !-translate-y-1/2 !border-0 !bg-transparent !opacity-0";

function KbGraphNode({ data }: NodeProps<KbNode>) {
  const Icon = GRAPH_KIND_ICON[data.kind];
  const root = data.kind === "root_sample";
  const tone = data.verdict ? TONE_CLASSES[data.verdict] : null;
  return (
    <div
      title={data.label}
      className={cn(
        "flex items-center gap-2 rounded-full border bg-popover/95 text-foreground shadow-[0_6px_20px_-8px_rgb(0_0_0/0.7)] backdrop-blur-sm transition-colors",
        root
          ? "border-primary/60 px-4 py-2 text-sm font-medium ring-4 ring-primary/15"
          : data.folded
            ? "border-dashed border-white/15 bg-popover/70 px-3 py-1.5 text-xs text-muted-foreground"
            : "border-white/12 px-3 py-1.5 text-xs",
        data.href && "cursor-pointer hover:border-primary/60",
      )}
    >
      <Handle type="target" position={Position.Top} className={HANDLE} isConnectable={false} />
      <Icon className={cn("size-3.5 shrink-0", tone ? tone.text : "text-muted-foreground")} aria-hidden />
      <span
        className={cn("truncate", root ? "max-w-[16rem]" : data.folded ? "max-w-[12rem]" : "max-w-[11rem] font-mono")}
      >
        {data.label}
      </span>
      {tone && !root && <span className={cn("size-1.5 shrink-0 rounded-full", tone.dot)} aria-hidden />}
      <Handle type="source" position={Position.Top} className={HANDLE} isConnectable={false} />
    </div>
  );
}

const NODE_TYPES = { kb: KbGraphNode };

const KIND_ORDER: GraphKind[] = ["file", "family", "yara_rule", "domain", "ip", "url", "other"];

/** Per kind, the graph shows this many IOC nodes and folds the rest into one "+N more" node (the full list is below the graph). */
const MAX_PER_KIND = 8;

const PLURAL: Partial<Record<GraphKind, string>> = {
  file: "files",
  domain: "domains",
  ip: "IP addresses",
  url: "URLs",
  yara_rule: "YARA rules",
  other: "nodes",
};

interface PreparedGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  /** Ids of "+N more" nodes. */
  folded: Set<string>;
}

/**
 * Keeps the graph legible: at most MAX_PER_KIND nodes per IOC kind, preferring
 * the ones shared with related samples so those links stay visible.
 */
function prepare(nodes: GraphNode[], edges: GraphEdge[]): PreparedGraph {
  const root = nodes.find((n) => n.node_type === "root_sample");
  if (!root) return { nodes, edges, folded: new Set() };
  const related = new Set(nodes.filter((n) => n.node_type === "related_sample").map((n) => n.id));
  const shared = new Set(
    edges.flatMap((e) => (related.has(e.source) ? [e.target] : related.has(e.target) ? [e.source] : [])),
  );
  const keep = new Set<string>([root.id, ...related]);
  const folded = new Set<string>();
  const extraNodes: GraphNode[] = [];
  const extraEdges: GraphEdge[] = [];

  for (const kind of KIND_ORDER) {
    const ofKind = nodes
      .filter((n) => n.id !== root.id && !related.has(n.id) && graphKind(n.node_type) === kind)
      .sort((a, b) => Number(shared.has(b.id)) - Number(shared.has(a.id)) || a.label.localeCompare(b.label));
    const limit = kind === "family" ? ofKind.length : MAX_PER_KIND;
    ofKind.slice(0, limit).forEach((n) => keep.add(n.id));
    const rest = ofKind.length - limit;
    if (rest > 0) {
      const id = `more:${kind}`;
      folded.add(id);
      extraNodes.push({
        id,
        label: `+${rest} more ${PLURAL[kind] ?? "nodes"}`,
        node_type: kind,
        metadata: {},
      });
      extraEdges.push({ source: root.id, target: id, label: "folded" });
    }
  }
  return {
    nodes: [...nodes.filter((n) => keep.has(n.id)), ...extraNodes],
    edges: [...edges.filter((e) => keep.has(e.source) && keep.has(e.target)), ...extraEdges],
    folded,
  };
}

/**
 * Staggered radial layout: the sample in the center; its files, family, rules
 * and IOCs around it, grouped by kind (clockwise from the top) and spread over
 * several elliptical lanes so labels do not collide; related samples outside,
 * next to the IOCs they share.
 */
function layout(nodes: GraphNode[], edges: GraphEdge[]): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  const root = nodes.find((n) => n.node_type === "root_sample") ?? nodes[0];
  if (!root) return pos;
  pos.set(root.id, { x: 0, y: 0 });

  const STRETCH = 1.75; // pills are wide, so the ellipse is too
  const BASE = 150;
  const LANE_GAP = 75;
  const ring = nodes
    .filter((n) => n.id !== root.id && n.node_type !== "related_sample")
    .sort(
      (a, b) =>
        KIND_ORDER.indexOf(graphKind(a.node_type)) - KIND_ORDER.indexOf(graphKind(b.node_type)) ||
        Number(a.id.startsWith("more:")) - Number(b.id.startsWith("more:")) ||
        a.label.localeCompare(b.label),
    );
  const lanes = Math.max(1, Math.ceil(ring.length / 12));
  ring.forEach((node, i) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / ring.length;
    const ry = BASE + (i % lanes) * LANE_GAP;
    pos.set(node.id, {
      x: ry * STRETCH * Math.cos(angle),
      y: ry * Math.sin(angle),
    });
  });

  const outer = BASE + lanes * LANE_GAP + 40;
  const used: number[] = [];
  const close = (a: number, b: number) => Math.abs(Math.atan2(Math.sin(a - b), Math.cos(a - b))) < 0.22;
  nodes
    .filter((n) => n.node_type === "related_sample")
    .forEach((node, i, all) => {
      const linked = edges
        .filter((e) => e.source === node.id || e.target === node.id)
        .map((e) => pos.get(e.source === node.id ? e.target : e.source))
        .filter((p): p is { x: number; y: number } => Boolean(p));
      let angle =
        linked.length > 0
          ? Math.atan2(
              linked.reduce((s, p) => s + p.y, 0) / linked.length,
              linked.reduce((s, p) => s + p.x, 0) / linked.length / STRETCH,
            )
          : -Math.PI / 2 + (2 * Math.PI * i) / all.length;
      for (let guard = 0; guard < 30 && used.some((u) => close(u, angle)); guard++) angle += 0.24;
      used.push(angle);
      pos.set(node.id, {
        x: outer * STRETCH * Math.cos(angle),
        y: outer * Math.sin(angle),
      });
    });

  resolveOverlaps(nodes, pos, root.id);
  return pos;
}

/** Approximate rendered pill size (labels are truncated around 24 characters). */
function nodeSize(node: GraphNode): { w: number; h: number } {
  if (node.node_type === "root_sample") return { w: Math.min(node.label.length, 30) * 8 + 64, h: 40 };
  return { w: Math.min(node.label.length, 24) * 7.3 + 52, h: 30 };
}

/** Pushes overlapping pills apart along their shortest overlap axis; the sample stays in the center. */
function resolveOverlaps(nodes: GraphNode[], pos: Map<string, { x: number; y: number }>, rootId: string) {
  const GAP_X = 14;
  const GAP_Y = 10;
  const items = nodes
    .filter((n) => pos.has(n.id))
    .map((n) => ({
      id: n.id,
      ...pos.get(n.id)!,
      ...nodeSize(n),
      fixed: n.id === rootId,
    }));
  for (let iteration = 0; iteration < 80; iteration++) {
    let moved = false;
    for (let i = 0; i < items.length; i++) {
      for (let j = i + 1; j < items.length; j++) {
        const a = items[i];
        const b = items[j];
        const dx = b.x - a.x;
        const dy = b.y - a.y;
        const ox = (a.w + b.w) / 2 + GAP_X - Math.abs(dx);
        const oy = (a.h + b.h) / 2 + GAP_Y - Math.abs(dy);
        if (ox <= 0 || oy <= 0) continue;
        moved = true;
        const share = a.fixed || b.fixed ? 1 : 0.5;
        if (ox < oy) {
          const step = (dx >= 0 ? 1 : -1) * ox * share;
          if (!a.fixed) a.x -= step;
          if (!b.fixed) b.x += step;
        } else {
          const step = (dy >= 0 ? 1 : -1) * oy * share;
          if (!a.fixed) a.y -= step;
          if (!b.fixed) b.y += step;
        }
      }
    }
    if (!moved) break;
  }
  for (const item of items) pos.set(item.id, { x: item.x, y: item.y });
}

function edgeStyle(label: string, shared: boolean): React.CSSProperties {
  if (label === "folded")
    return {
      stroke: "oklch(1 0 0 / 10%)",
      strokeDasharray: "1 4",
      strokeWidth: 1.25,
    };
  if (shared)
    return {
      stroke: "oklch(0.82 0.15 78 / 55%)",
      strokeDasharray: "2 4",
      strokeWidth: 1.5,
    };
  if (label === "extracted_file")
    return {
      stroke: "oklch(0.8 0.125 208 / 70%)",
      strokeDasharray: "6 4",
      strokeWidth: 1.5,
    };
  return { stroke: "oklch(1 0 0 / 16%)", strokeWidth: 1.25 };
}

interface IntelGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  className?: string;
}

export function IntelGraph({ nodes, edges, className }: IntelGraphProps) {
  const router = useRouter();

  const { flowNodes, flowEdges, kinds } = React.useMemo(() => {
    const graph = prepare(nodes, edges);
    const positions = layout(graph.nodes, graph.edges);
    const rootId = graph.nodes.find((n) => n.node_type === "root_sample")?.id;
    const flowNodes: KbNode[] = graph.nodes
      .filter((n) => positions.has(n.id))
      .map((n) => {
        const kind = graphKind(n.node_type);
        const verdict = typeof n.metadata.verdict === "string" ? normalizeVerdict(n.metadata.verdict) : null;
        const folded = graph.folded.has(n.id);
        return {
          id: n.id,
          type: "kb",
          position: positions.get(n.id)!,
          data: {
            label: n.label,
            kind,
            verdict,
            href: folded ? null : nodeHref(n),
            folded,
          },
          ariaLabel: folded ? n.label : `${strings.report.nodeKinds[kind]}: ${n.label}`,
        };
      });
    const flowEdges: Edge[] = graph.edges
      .filter((e) => positions.has(e.source) && positions.has(e.target))
      .map((e, i) => {
        const shared = e.label !== "folded" && e.source !== rootId && e.target !== rootId;
        return {
          id: `${e.source}->${e.target}:${i}`,
          source: e.source,
          target: e.target,
          type: "straight",
          style: edgeStyle(e.label, shared),
          focusable: false,
        };
      });
    const kinds = [...new Set(flowNodes.map((n) => n.data.kind))];
    return { flowNodes, flowEdges, kinds };
  }, [nodes, edges]);

  const hasShared = flowEdges.some((e) => (e.style as React.CSSProperties).strokeDasharray === "2 4");
  const hasExtracted = edges.some((e) => e.label === "extracted_file");

  return (
    <div className="space-y-2">
      <div
        className={cn("kb-graph relative overflow-hidden rounded-lg border border-white/[0.06] bg-black/20", className)}
      >
        <ReactFlow
          defaultNodes={flowNodes}
          defaultEdges={flowEdges}
          nodeTypes={NODE_TYPES}
          nodeOrigin={[0.5, 0.5]}
          colorMode="dark"
          fitView
          fitViewOptions={{ padding: 0.08, maxZoom: 1.1 }}
          minZoom={0.15}
          maxZoom={2.5}
          nodesConnectable={false}
          edgesFocusable={false}
          onNodeClick={(_, node) => {
            const href = (node.data as KbNodeData).href;
            if (href) router.push(href);
          }}
        >
          <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="oklch(1 0 0 / 9%)" />
          <Controls showInteractive={false} position="top-right" fitViewOptions={{ padding: 0.08, maxZoom: 1.1 }} />
        </ReactFlow>
      </div>
      <div className="text-[11px] text-muted-foreground">
        <span className="sr-only">{strings.report.graphLegend}: </span>
        <ul className="flex flex-wrap gap-x-3 gap-y-1">
          {kinds.map((kind) => {
            const Icon = GRAPH_KIND_ICON[kind];
            return (
              <li key={kind} className="flex items-center gap-1">
                <Icon className="size-3" aria-hidden /> {strings.report.nodeKinds[kind]}
              </li>
            );
          })}
          {hasExtracted && (
            <li className="flex items-center gap-1.5">
              <svg width="18" height="4" aria-hidden>
                <line
                  x1="0"
                  y1="2"
                  x2="18"
                  y2="2"
                  stroke="oklch(0.8 0.125 208)"
                  strokeWidth="1.5"
                  strokeDasharray="6 4"
                />
              </svg>
              {strings.report.edgeKinds.extracted_file}
            </li>
          )}
          {hasShared && (
            <li className="flex items-center gap-1.5">
              <svg width="18" height="4" aria-hidden>
                <line
                  x1="0"
                  y1="2"
                  x2="18"
                  y2="2"
                  stroke="oklch(0.82 0.15 78)"
                  strokeWidth="1.5"
                  strokeDasharray="2 4"
                />
              </svg>
              {strings.report.edgeKinds.shared}
            </li>
          )}
        </ul>
      </div>
    </div>
  );
}
