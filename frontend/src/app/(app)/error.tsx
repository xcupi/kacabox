"use client";

import * as React from "react";
import { BugIcon, RefreshCwIcon, RotateCcwIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { strings } from "@/content/strings";

/**
 * Error boundary for every page inside the app shell: the sidebar and top bar
 * stay usable, the broken page offers a retry and its technical details.
 */
export default function AppError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const S = strings.errors;
  const headingRef = React.useRef<HTMLHeadingElement>(null);

  React.useEffect(() => {
    console.error(error);
    headingRef.current?.focus();
  }, [error]);

  return (
    <Empty className="glass rounded-xl border border-glass-border py-14">
      <EmptyHeader>
        <EmptyMedia variant="icon">
          <BugIcon />
        </EmptyMedia>
        <EmptyTitle>
          <h1 ref={headingRef} tabIndex={-1} className="outline-none">
            {S.crashTitle}
          </h1>
        </EmptyTitle>
        <EmptyDescription>{S.crashBody}</EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <div className="flex flex-wrap justify-center gap-2">
          <Button onClick={reset}>
            <RotateCcwIcon /> {S.tryAgain}
          </Button>
          <Button variant="outline" onClick={() => window.location.reload()}>
            <RefreshCwIcon /> {S.reload}
          </Button>
        </div>
        {(error.message || error.digest) && (
          <details className="mt-2 w-full max-w-md text-left">
            <summary className="cursor-pointer rounded-md px-1 text-xs text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring">
              {S.technicalDetails}
            </summary>
            <pre className="mt-2 max-h-40 overflow-auto rounded-md border border-glass-border bg-black/30 p-2 font-mono text-xs break-all whitespace-pre-wrap text-muted-foreground">
              {error.message}
              {error.digest ? `\n${S.errorId(error.digest)}` : ""}
            </pre>
          </details>
        )}
      </EmptyContent>
    </Empty>
  );
}
