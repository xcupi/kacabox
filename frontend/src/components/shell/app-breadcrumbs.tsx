"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb";
import { strings } from "@/content/strings";
import { truncateMiddle } from "@/lib/format";
import { useRecent, type RecentState } from "@/lib/recent";
import { cn } from "@/lib/utils";

interface Crumb {
  label: string;
  href?: string;
  mono?: boolean;
}

function buildCrumbs(pathname: string, recent: RecentState): Crumb[] {
  const samples: Crumb = { label: strings.nav.samples, href: "/samples" };
  const segments = pathname.split("/").filter(Boolean);

  if (segments[0] === "samples") return [{ label: strings.nav.samples }];
  if (segments[0] === "system") return [{ label: strings.nav.systemHealth }];
  if (segments[0] === "settings") return [{ label: strings.nav.settings }];

  if (segments[0] === "sample" && segments[1]) {
    const sha = decodeURIComponent(segments[1]);
    const known = recent.samples.find((s) => s.sha256 === sha);
    return [samples, known ? { label: known.filename } : { label: truncateMiddle(sha, 8, 8), mono: true }];
  }

  if (segments[0] === "run" && segments[1]) {
    const runId = decodeURIComponent(segments[1]);
    const known = recent.runs.find((r) => r.runId === runId);
    return [
      samples,
      known ? { label: known.filename, href: `/sample/${known.sha256}` } : { label: strings.nav.sample },
      { label: strings.nav.liveCockpit },
    ];
  }

  return [{ label: strings.nav.overview }];
}

/** Location trail in the top bar; on phones only the current page is shown. */
export function AppBreadcrumbs({ className }: { className?: string }) {
  const pathname = usePathname();
  const recent = useRecent();
  const crumbs = buildCrumbs(pathname, recent);

  return (
    <Breadcrumb className={cn("min-w-0", className)}>
      <BreadcrumbList className="flex-nowrap">
        {crumbs.map((crumb, i) => {
          const last = i === crumbs.length - 1;
          return (
            <React.Fragment key={`${crumb.label}-${i}`}>
              {i > 0 && <BreadcrumbSeparator className="hidden md:block" />}
              <BreadcrumbItem className={cn(last ? "min-w-0" : "hidden md:inline-flex")}>
                {crumb.href && !last ? (
                  <BreadcrumbLink asChild>
                    <Link href={crumb.href} className="max-w-48 truncate">
                      {crumb.label}
                    </Link>
                  </BreadcrumbLink>
                ) : (
                  <BreadcrumbPage className={cn("truncate font-medium", crumb.mono && "font-mono text-sm")}>
                    {crumb.label}
                  </BreadcrumbPage>
                )}
              </BreadcrumbItem>
            </React.Fragment>
          );
        })}
      </BreadcrumbList>
    </Breadcrumb>
  );
}
