"use client";

import Link from "next/link";
import { GraphEdge, GraphNode } from "@/lib/api";

interface IntelGraphViewProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

const NODE_COLORS: Record<string, { fill: string; stroke: string; badge: string }> = {
  root_sample: { fill: "#0e7490", stroke: "#22d3ee", badge: "ROOT" },
  related_sample: { fill: "#9f1239", stroke: "#fb7185", badge: "PIVOT" },
  file: { fill: "#7c2d12", stroke: "#fb923c", badge: "FILE" },
  domain: { fill: "#854d0e", stroke: "#facc15", badge: "DOM" },
  ip: { fill: "#991b1b", stroke: "#f87171", badge: "IP" },
  url: { fill: "#4c1d95", stroke: "#a78bfa", badge: "URL" },
  family: { fill: "#881337", stroke: "#f43f5e", badge: "FAM" },
  yara_rule: { fill: "#065f46", stroke: "#34d399", badge: "YARA" },
};

export default function IntelGraphView({ nodes, edges }: IntelGraphViewProps) {
  const width = 540;
  const height = 280;
  const cx = width / 2;
  const cy = height / 2;

  const root = nodes.find((n) => n.node_type === "root_sample") || nodes[0];
  const others = nodes.filter((n) => n.id !== root?.id).slice(0, 14);

  const coords: Record<string, { x: number; y: number }> = {};
  if (root) {
    coords[root.id] = { x: cx, y: cy };
  }
  others.forEach((n, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(others.length, 1) - Math.PI / 2;
    const rx = idx % 2 === 0 ? 185 : 135;
    const ry = idx % 2 === 0 ? 105 : 85;
    coords[n.id] = {
      x: cx + rx * Math.cos(angle),
      y: cy + ry * Math.sin(angle),
    };
  });

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-slate-800 bg-slate-950/90 overflow-hidden">
        <svg viewBox={`0 0 ${width} ${height}`} className="w-full h-64">
          {edges.map((e, i) => {
            const p1 = coords[e.source];
            const p2 = coords[e.target];
            if (!p1 || !p2) return null;
            return (
              <line
                key={`${e.source}-${e.target}-${i}`}
                x1={p1.x}
                y1={p1.y}
                x2={p2.x}
                y2={p2.y}
                stroke="#334155"
                strokeWidth="1.2"
                strokeDasharray={e.label === "extracted_file" ? "4 2" : undefined}
              />
            );
          })}
          {nodes.slice(0, 15).map((n) => {
            const p = coords[n.id];
            if (!p) return null;
            const style = NODE_COLORS[n.node_type] || { fill: "#1e293b", stroke: "#94a3b8", badge: "IOC" };
            const r = n.node_type === "root_sample" ? 20 : 13;
            const label = n.label.length > 18 ? `${n.label.slice(0, 16)}…` : n.label;
            return (
              <g key={n.id} transform={`translate(${p.x}, ${p.y})`}>
                <circle r={r} fill={style.fill} stroke={style.stroke} strokeWidth="2" />
                <text
                  textAnchor="middle"
                  dy="3"
                  fill="#f8fafc"
                  fontSize="8"
                  fontWeight="700"
                  fontFamily="monospace"
                >
                  {style.badge}
                </text>
                <text textAnchor="middle" y={r + 11} fill="#cbd5e1" fontSize="9" fontFamily="monospace">
                  {label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      {/* Clickable Pivot List */}
      <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
        {nodes.map((node) => {
          const pivotSha =
            (node.node_type === "related_sample" || node.node_type === "file") &&
            typeof node.metadata.sha256 === "string"
              ? node.metadata.sha256
              : null;
          return (
            <div
              key={node.id}
              className="flex items-center justify-between rounded-sm border border-slate-800 bg-slate-900/70 px-2.5 py-1.5 text-xs"
            >
              <div className="truncate">
                <span className="text-[10px] uppercase px-1.5 py-0.5 rounded-sm bg-slate-800 text-cyan-300 mr-2">
                  {node.node_type}
                </span>
                {pivotSha ? (
                  <Link href={`/sample/${pivotSha}`} className="text-cyan-300 hover:underline font-mono">
                    {typeof node.metadata.filename === "string" ? `${node.metadata.filename} (${node.label.slice(0, 12)})` : node.label}
                  </Link>
                ) : (
                  <span className="text-slate-200 font-mono">{node.label}</span>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
