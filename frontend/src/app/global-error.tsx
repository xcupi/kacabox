"use client";

import "./globals.css";

import { strings } from "@/content/strings";

/** Last-resort boundary when the root layout itself fails: a minimal page with a retry. */
export default function GlobalError({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  const S = strings.errors;
  return (
    <html lang="en" className="dark">
      <body className="kb-backdrop flex min-h-svh items-center justify-center bg-background p-6 font-sans text-foreground">
        <main className="glass w-full max-w-md rounded-xl border border-glass-border p-8 text-center">
          <h1 className="text-xl font-semibold">{S.startupTitle}</h1>
          <p className="mt-2 text-sm text-muted-foreground">{S.startupBody}</p>
          {error.digest && <p className="mt-2 font-mono text-xs text-muted-foreground">{S.errorId(error.digest)}</p>}
          <button
            type="button"
            onClick={reset}
            className="mt-6 inline-flex h-9 items-center rounded-md bg-primary px-4 text-sm font-medium text-primary-foreground outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50"
          >
            {S.tryAgain}
          </button>
        </main>
      </body>
    </html>
  );
}
