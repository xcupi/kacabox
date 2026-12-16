"use client";

import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { SessionProvider } from "@/lib/session";

import { AppSidebar } from "./app-sidebar";
import { CommandPaletteProvider } from "./command-palette";
import { ReadOnlyNotice, SessionGate } from "./session-gate";
import { SubmissionNotifier } from "./submission-notifier";
import { TopBar } from "./top-bar";

/**
 * Authenticated application frame: glass sidebar, sticky top bar with
 * breadcrumbs, search (⌘K) and system status, then the page content.
 *
 * Pages that have not been rebuilt yet wrap themselves in `.kb-legacy`
 * (see the sample and run layouts), which keeps their original typography
 * until their own phase replaces them.
 */
export function AppShell({ defaultOpen, children }: { defaultOpen: boolean; children: React.ReactNode }) {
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
                <div className="mx-auto w-full max-w-7xl px-4 py-6 sm:px-6">{children}</div>
              </SessionGate>
            </div>
          </SidebarInset>
        </SidebarProvider>
        <SubmissionNotifier />
      </CommandPaletteProvider>
    </SessionProvider>
  );
}
