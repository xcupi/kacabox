import { Suspense } from "react";
import type { Metadata } from "next";

import { ReportView } from "@/components/report/report-view";

export const metadata: Metadata = {
  title: "Sample report — KacaBox",
};

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export default async function SampleReportPage({ params }: { params: Promise<{ sha256: string }> }) {
  const { sha256 } = await params;
  // useSearchParams() (tab state) needs a Suspense boundary.
  return (
    <Suspense>
      <ReportView sha256={safeDecode(sha256)} />
    </Suspense>
  );
}
