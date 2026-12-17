import type { Metadata } from "next";

import { SystemView } from "@/components/system/system-view";

export const metadata: Metadata = {
  title: "System health — KacaBox",
};

export default function SystemHealthPage() {
  return <SystemView />;
}
