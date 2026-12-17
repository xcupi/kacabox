"use client";

import { EyeIcon, RotateCwIcon, ServerCrashIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import { useSession } from "@/lib/session";

function ContentSkeleton() {
  return (
    <div className="mx-auto w-full max-w-7xl space-y-4 px-4 py-6 sm:px-6" aria-busy="true" aria-live="polite">
      <span className="sr-only">{strings.session.checking}</span>
      <Skeleton className="h-8 w-64" />
      <div className="grid gap-4 lg:grid-cols-3">
        <Skeleton className="h-40 lg:col-span-2" />
        <Skeleton className="h-40" />
      </div>
      <Skeleton className="h-72" />
    </div>
  );
}

/**
 * Renders page content only once the session is verified, so protected pages
 * never flash before the redirect to sign-in and never fire API calls without
 * a valid token.
 */
export function SessionGate({ children }: { children: React.ReactNode }) {
  const { status, error, retry } = useSession();

  if (status === "loading") return <ContentSkeleton />;

  if (status === "offline") {
    return (
      <div className="mx-auto w-full max-w-7xl px-4 py-10 sm:px-6">
        <Empty className="glass rounded-xl border border-glass-border py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <ServerCrashIcon />
            </EmptyMedia>
            <EmptyTitle>{strings.session.offlineTitle}</EmptyTitle>
            <EmptyDescription>{error ?? strings.session.offlineBody}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button onClick={retry}>
              <RotateCwIcon /> {strings.actions.retry}
            </Button>
          </EmptyContent>
        </Empty>
      </div>
    );
  }

  return <>{children}</>;
}

/** Slim notice for read-only accounts so missing actions are not a mystery. */
export function ReadOnlyNotice() {
  const { status, role } = useSession();
  if (status !== "authenticated" || role !== "readonly") return null;
  return (
    <div className="border-b border-info/20 bg-info/[0.07] px-4 py-2 text-xs text-info sm:px-6 print:hidden" role="note">
      <span className="mx-auto flex max-w-7xl items-center gap-2">
        <EyeIcon className="size-3.5 shrink-0" aria-hidden />
        {strings.session.readOnlyNotice}
      </span>
    </div>
  );
}
