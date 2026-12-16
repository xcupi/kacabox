"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { toast } from "sonner";

import { strings } from "@/content/strings";
import { refreshPublicHealth } from "@/hooks/use-public-health";
import { subscribeSubmitEvents } from "@/lib/submit-queue";
import { normalizeVerdict } from "@/lib/verdict";

/**
 * Turns submission results into navigation and toasts.
 *  - One file submitted from the Overview → open its report.
 *  - Several files → one summary toast when the batch is done (results stay listed in the panel).
 *  - Finished while the analyst is on another page → a toast with "Open report".
 */
export function SubmissionNotifier() {
  const router = useRouter();

  React.useEffect(
    () =>
      subscribeSubmitEvents((event) => {
        if (event.type === "done") {
          void refreshPublicHealth();
          const { item, openReport, panelVisible } = event;
          const result = item.result;
          if (!result) return;
          const verdict = strings.verdict[normalizeVerdict(result.verdict)];
          const detail = `${verdict} · score ${result.threat_score}`;
          if (openReport) {
            toast.success(result.deduplicated ? strings.upload.deduplicated : strings.upload.done, {
              description: `${item.name} — ${detail}`,
            });
            router.push(`/sample/${result.sha256}`);
          } else if (!panelVisible) {
            toast.success(strings.upload.offscreenDone(item.name), {
              description: detail,
              action: { label: strings.upload.openReport, onClick: () => router.push(`/sample/${result.sha256}`) },
            });
          }
        } else if (event.type === "error") {
          if (!event.panelVisible) {
            toast.error(strings.upload.offscreenFailed(event.item.name), { description: event.item.error });
          }
        } else if (event.type === "batch-finished" && event.panelVisible) {
          const total = event.items.length;
          const done = event.items.filter((i) => i.status === "done");
          const failed = event.items.filter((i) => i.status === "error").length;
          const malicious = done.filter((i) => normalizeVerdict(i.result?.verdict) === "malicious").length;
          if (done.length === 0) {
            if (failed > 0) toast.error(strings.upload.batchFailed(failed));
            return;
          }
          const parts = [
            malicious > 0 ? `${malicious} malicious` : null,
            failed > 0 ? `${failed} failed` : null,
          ].filter(Boolean);
          const title =
            done.length === total ? strings.upload.batchDone(done.length) : strings.upload.batchPartial(done.length, total);
          const options = { description: parts.length > 0 ? parts.join(" · ") : undefined };
          if (failed > 0) toast.warning(title, options);
          else toast.success(title, options);
        }
      }),
    [router]
  );

  return null;
}
