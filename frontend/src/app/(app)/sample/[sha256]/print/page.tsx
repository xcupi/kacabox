import type { Metadata } from "next";

import { PrintReport } from "@/components/report/print-report";
import { strings } from "@/content/strings";

export const metadata: Metadata = {
  title: `${strings.print.pageTitle} — KacaBox`,
};

function safeDecode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** Printable report: rendered without the app shell (see AppShell) on a white "paper" sheet. */
export default async function PrintReportPage({ params }: { params: Promise<{ sha256: string }> }) {
  const { sha256 } = await params;
  return <PrintReport sha256={safeDecode(sha256)} />;
}
