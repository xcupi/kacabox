import type { Metadata } from "next";

import { CockpitView } from "@/components/cockpit/cockpit-view";

export const metadata: Metadata = {
  title: "Live cockpit — KacaBox",
};

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export default async function LiveCockpitPage({ params }: { params: Promise<{ runId: string }> }) {
  const { runId } = await params;
  const id = safeDecode(runId);
  // A new run starts with fresh cockpit state (tab, selection, filters).
  return <CockpitView key={id} runId={id} />;
}
