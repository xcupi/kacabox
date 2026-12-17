import type { Metadata } from "next";
import Link from "next/link";
import { FlaskConicalIcon, LayoutDashboardIcon, MapPinOffIcon } from "lucide-react";

import { BrandLogo } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { strings } from "@/content/strings";

export const metadata: Metadata = {
  title: `${strings.errors.notFoundTitle} — KacaBox`,
};

/** Unknown URLs: a branded 404 with a way back, outside the app shell (no session needed). */
export default function NotFound() {
  const S = strings.errors;
  return (
    <div className="kb-backdrop flex min-h-svh flex-col">
      <header className="px-6 py-5">
        <Link href="/" className="inline-flex rounded-md outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50">
          <BrandLogo />
          <span className="sr-only">{S.goOverview}</span>
        </Link>
      </header>
      <main className="flex flex-1 items-center justify-center px-4 pb-16">
        <div className="glass w-full max-w-md rounded-xl border border-glass-border p-8 text-center">
          <div className="mx-auto mb-4 flex size-12 items-center justify-center rounded-lg bg-muted text-muted-foreground">
            <MapPinOffIcon className="size-6" aria-hidden />
          </div>
          <p className="font-mono text-xs tracking-wide text-primary uppercase">{S.notFoundCode}</p>
          <h1 className="mt-2 text-xl font-semibold tracking-tight">{S.notFoundTitle}</h1>
          <p className="mt-2 text-sm text-balance text-muted-foreground">{S.notFoundBody}</p>
          <div className="mt-6 flex flex-wrap justify-center gap-2">
            <Button asChild>
              <Link href="/">
                <LayoutDashboardIcon /> {S.goOverview}
              </Link>
            </Button>
            <Button asChild variant="outline">
              <Link href="/samples">
                <FlaskConicalIcon /> {S.browseSamples}
              </Link>
            </Button>
          </div>
        </div>
      </main>
    </div>
  );
}
