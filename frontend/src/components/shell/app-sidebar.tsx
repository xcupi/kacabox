"use client";

import * as React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  ActivityIcon,
  FlaskConicalIcon,
  HeartPulseIcon,
  LayoutDashboardIcon,
  SettingsIcon,
  UploadCloudIcon,
} from "lucide-react";

import { BrandMark, VerdictDot } from "@/components/kb";
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarRail,
  useSidebar,
} from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { useRecent } from "@/lib/recent";
import { useSession } from "@/lib/session";
import { isPending, requestSubmitFocus, useSubmitQueue } from "@/lib/submit-queue";

import { NavUser } from "./nav-user";

/**
 * Primary navigation. Pages are added here as each revamp phase lands, so the
 * sidebar never links to a screen that does not exist yet.
 */
const NAV_ITEMS = [
  { href: "/", label: strings.nav.overview, icon: LayoutDashboardIcon, match: (p: string) => p === "/" },
  {
    href: "/samples",
    label: strings.nav.samples,
    icon: FlaskConicalIcon,
    // A sample report is part of the Samples section.
    match: (p: string) => p === "/samples" || p.startsWith("/sample/"),
  },
  { href: "/system", label: strings.nav.systemHealth, icon: HeartPulseIcon, match: (p: string) => p === "/system" },
  { href: "/settings", label: strings.nav.settings, icon: SettingsIcon, match: (p: string) => p === "/settings" },
] as const;

export function AppSidebar() {
  const pathname = usePathname();
  const { canAnalyze } = useSession();
  const { isMobile, setOpenMobile } = useSidebar();
  const recent = useRecent();
  const uploading = useSubmitQueue().some(isPending);

  // Close the mobile drawer after navigating.
  React.useEffect(() => {
    if (isMobile) setOpenMobile(false);
  }, [pathname, isMobile, setOpenMobile]);

  return (
    <Sidebar collapsible="icon">
      {/* One navigation landmark for the whole sidebar (pages, recent items, account). */}
      <nav aria-label={strings.nav.mainNavigation} className="flex min-h-0 flex-1 flex-col">
        <SidebarHeader className="gap-3">
          <SidebarMenu>
            <SidebarMenuItem>
              <SidebarMenuButton size="lg" asChild tooltip={strings.app.name} className="hover:bg-transparent">
                <Link href="/">
                  {/* Wrapped so the menu button's [&>svg]:size-4 rule does not shrink the mark. */}
                  <span className="flex size-8 shrink-0 items-center justify-center">
                    <BrandMark className="size-8" />
                  </span>
                  <span className="flex flex-col leading-none group-data-[collapsible=icon]:hidden">
                    <span className="text-[15px] font-semibold tracking-tight text-foreground">
                      Kaca<span className="text-primary">Box</span>
                    </span>
                    <span className="mt-1 text-[10px] font-medium tracking-[0.16em] text-muted-foreground uppercase">
                      SOC Sandbox
                    </span>
                  </span>
                </Link>
              </SidebarMenuButton>
            </SidebarMenuItem>
            {canAnalyze && (
              <SidebarMenuItem>
                <SidebarMenuButton
                  asChild
                  tooltip={strings.nav.submitSample}
                  className="bg-primary font-medium text-primary-foreground hover:bg-primary/90 hover:text-primary-foreground active:bg-primary/90 active:text-primary-foreground"
                >
                  <Link
                    href="/#submit"
                    onClick={() => {
                      if (isMobile) {
                        // Close the drawer first; it hands focus back to its trigger when it unmounts.
                        setOpenMobile(false);
                        window.setTimeout(requestSubmitFocus, 400);
                      } else {
                        requestSubmitFocus();
                      }
                    }}
                  >
                    {uploading ? <Spinner /> : <UploadCloudIcon />}
                    <span>{strings.nav.submitSample}</span>
                  </Link>
                </SidebarMenuButton>
              </SidebarMenuItem>
            )}
          </SidebarMenu>
        </SidebarHeader>

        <SidebarContent>
          <SidebarGroup>
            <SidebarGroupLabel>{strings.nav.workspace}</SidebarGroupLabel>
            <SidebarMenu>
              {NAV_ITEMS.map((item) => (
                <SidebarMenuItem key={item.href}>
                  <SidebarMenuButton asChild isActive={item.match(pathname)} tooltip={item.label}>
                    <Link href={item.href} aria-current={pathname === item.href ? "page" : undefined}>
                      <item.icon />
                      <span>{item.label}</span>
                    </Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroup>

          {recent.samples.length > 0 && (
            <SidebarGroup className="group-data-[collapsible=icon]:hidden">
              <SidebarGroupLabel>{strings.nav.recentSamples}</SidebarGroupLabel>
              <SidebarMenu>
                {recent.samples.slice(0, 5).map((s) => (
                  <SidebarMenuItem key={s.sha256}>
                    <SidebarMenuButton asChild size="sm" isActive={pathname === `/sample/${s.sha256}`}>
                      <Link
                        href={`/sample/${s.sha256}`}
                        title={s.filename}
                        aria-current={pathname === `/sample/${s.sha256}` ? "page" : undefined}
                      >
                        <VerdictDot verdict={s.verdict} />
                        <span className="truncate">{s.filename}</span>
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarGroup>
          )}

          {recent.runs.length > 0 && (
            <SidebarGroup className="group-data-[collapsible=icon]:hidden">
              <SidebarGroupLabel>{strings.nav.liveSessions}</SidebarGroupLabel>
              <SidebarMenu>
                {recent.runs.slice(0, 3).map((r) => (
                  <SidebarMenuItem key={r.runId}>
                    <SidebarMenuButton asChild size="sm" isActive={pathname === `/run/${r.runId}/cockpit`}>
                      <Link
                        href={`/run/${r.runId}/cockpit`}
                        title={`${r.filename} · ${r.status}`}
                        aria-current={pathname === `/run/${r.runId}/cockpit` ? "page" : undefined}
                      >
                        <ActivityIcon
                          className={
                            r.status === "running" || r.status === "queued" ? "text-primary" : "text-muted-foreground"
                          }
                        />
                        <span className="truncate">{r.filename}</span>
                        <span className="ml-auto shrink-0 font-mono text-[10px] text-muted-foreground">
                          {r.runId.slice(0, 6)}
                        </span>
                      </Link>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                ))}
              </SidebarMenu>
            </SidebarGroup>
          )}
        </SidebarContent>

        <SidebarFooter>
          <NavUser />
        </SidebarFooter>
      </nav>
      <SidebarRail />
    </Sidebar>
  );
}
