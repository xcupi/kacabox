"use client";

import { usePathname } from "next/navigation";

import { SidebarInset, SidebarProvider } from "@/components/ui/sidebar";
import { strings } from "@/content/strings";
import { SessionProvider } from "@/lib/session";
import { cn } from "@/lib/utils";

import { AppSidebar } from "./app-sidebar";
import { CommandPaletteProvider } from "./command-palette";
import { ReadOnlyNotice, SessionGate } from "./session-gate";
import { ShortcutsProvider } from "./shortcuts-dialog";
import { SubmissionNotifier } from "./submission-notifier";
import { TopBar } from "./top-bar";

export const MAIN_CONTENT_ID = "main-content";

/** First focusable element on every page: jumps past the sidebar and top bar (WCAG 2.4.1). */
export function SkipLink() {
  return (
    <a
      href={`#${MAIN_CONTENT_ID}`}
      onClick={(e) => {
        // Move focus explicitly: a hash link alone does not focus the target in every browser.
        const main = document.getElementById(MAIN_CONTENT_ID);
        if (!main) return;
        e.preventDefault();
        main.focus();
        main.scrollIntoView({ block: "start" });
      }}
      className="fixed top-2 left-2 z-[60] -translate-y-24 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground shadow-lg transition-transform outline-none focus-visible:translate-y-0 focus-visible:ring-[3px] focus-visible:ring-ring/50 print:hidden"
    >
      {strings.nav.skipToContent}
    </a>
  );
}

/**
 * Authenticated application frame: glass sidebar (navigation landmark), sticky
 * top bar (banner) with breadcrumbs, search (⌘K) and system status, then the
 * page content in <main>. The live cockpit (/run/…) uses the full width; other
 * pages are capped. Print views (…/print) get the bare page without chrome.
 */
export function AppShell({ defaultOpen, children }: { defaultOpen: boolean; children: React.ReactNode }) {
  const pathname = usePathname();
  const wide = pathname.startsWith("/run/");

  if (pathname.endsWith("/print")) {
    return (
      <SessionProvider>
        <SkipLink />
        <main id={MAIN_CONTENT_ID} tabIndex={-1} className="kb-backdrop min-h-svh outline-none print:bg-none">
          <SessionGate>{children}</SessionGate>
        </main>
      </SessionProvider>
    );
  }

  return (
    <SessionProvider>
      <ShortcutsProvider>
        <CommandPaletteProvider>
          <SkipLink />
          <SidebarProvider defaultOpen={defaultOpen} className="kb-backdrop">
            <AppSidebar />
            <SidebarInset className="min-w-0 bg-transparent">
              <TopBar />
              <main id={MAIN_CONTENT_ID} tabIndex={-1} className="flex-1 outline-none">
                <ReadOnlyNotice />
                <SessionGate>
                  <div className={cn("mx-auto w-full px-4 py-6 sm:px-6", wide ? "max-w-[120rem]" : "max-w-7xl")}>
                    {children}
                  </div>
                </SessionGate>
              </main>
            </SidebarInset>
          </SidebarProvider>
          <SubmissionNotifier />
        </CommandPaletteProvider>
      </ShortcutsProvider>
    </SessionProvider>
  );
}
