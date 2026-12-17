"use client";

import { usePathname } from "next/navigation";

import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { SessionProvider } from "@/lib/session";
import { cn } from "@/lib/utils";

import { AppSidebar } from "./app-sidebar";
import { CommandPaletteProvider } from "./command-palette";
import { ReadOnlyNotice, SessionGate } from "./session-gate";
import { SubmissionNotifier } from "./submission-notifier";
import { TopBar } from "./top-bar";

/**
 * Authenticated application frame: glass sidebar, sticky top bar with
 * breadcrumbs, search (⌘K) and system status, then the page content.
 * The live cockpit (/run/…) uses the full width; other pages are capped.
 */
export function AppShell({ defaultOpen, children }: { defaultOpen: boolean; children: React.ReactNode }) {
  const wide = usePathname().startsWith("/run/");
  return (
    <SessionProvider>
      <CommandPaletteProvider>
        <SidebarProvider defaultOpen={defaultOpen} className="kb-backdrop">
          <AppSidebar />
          <SidebarInset className="min-w-0 bg-transparent">
            <TopBar />
            <ReadOnlyNotice />
            <div className="flex-1">
              <SessionGate>
                <div className={cn("mx-auto w-full px-4 py-6 sm:px-6", wide ? "max-w-[120rem]" : "max-w-7xl")}>
                  {children}
                </div>
              </SessionGate>
            </div>
          </SidebarInset>
        </SidebarProvider>
        <SubmissionNotifier />
      </CommandPaletteProvider>
    </SessionProvider>
  );
}
