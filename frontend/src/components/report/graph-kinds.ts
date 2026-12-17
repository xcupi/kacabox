import {
  BugIcon,
  CircleDotIcon,
  FileIcon,
  FlaskConicalIcon,
  GlobeIcon,
  LinkIcon,
  NetworkIcon,
  ScanSearchIcon,
  type LucideIcon,
} from "lucide-react";

export type GraphKind =
  "root_sample" | "related_sample" | "file" | "domain" | "ip" | "url" | "family" | "yara_rule" | "other";

const KNOWN = new Set<GraphKind>([
  "root_sample",
  "related_sample",
  "file",
  "domain",
  "ip",
  "url",
  "family",
  "yara_rule",
]);

export function graphKind(nodeType: string): GraphKind {
  return KNOWN.has(nodeType as GraphKind) ? (nodeType as GraphKind) : "other";
}

export const GRAPH_KIND_ICON: Record<GraphKind, LucideIcon> = {
  root_sample: FlaskConicalIcon,
  related_sample: FlaskConicalIcon,
  file: FileIcon,
  domain: GlobeIcon,
  ip: NetworkIcon,
  url: LinkIcon,
  family: BugIcon,
  yara_rule: ScanSearchIcon,
  other: CircleDotIcon,
};

/** Display order of node kinds in lists and the legend. */
export const GRAPH_KIND_ORDER: readonly GraphKind[] = [
  "related_sample",
  "file",
  "family",
  "yara_rule",
  "domain",
  "ip",
  "url",
  "other",
];
