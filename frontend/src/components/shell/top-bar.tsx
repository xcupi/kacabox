"use client";

import { SearchIcon } from "lucide-react";

import { Kbd } from "@/components/ui/kbd";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { strings } from "@/content/strings";

import { AppBreadcrumbs } from "./app-breadcrumbs";
import { useCommandPalette, usePaletteShortcutLabel } from "./command-palette";
import { SystemStatus } from "./system-status";

export function TopBar() {
  const { setOpen } = useCommandPalette();
  const shortcut = usePaletteShortcutLabel();

  return (
    <header className="glass-strong sticky top-0 z-30 flex h-14 shrink-0 items-center gap-2 border-b border-glass-border px-3 sm:px-4 print:hidden">
      <SidebarTrigger className="-ml-1" aria-label={strings.nav.toggleSidebar} />
      <Separator orientation="vertical" className="mr-1 data-[orientation=vertical]:h-5" />
      <AppBreadcrumbs className="flex-1" />

      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label={strings.nav.commandPalette}
        className="inline-flex h-9 shrink-0 items-center gap-2 rounded-md border border-input bg-white/[0.03] px-2.5 text-sm text-muted-foreground transition-colors outline-none hover:bg-white/[0.06] hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50 md:w-64 lg:w-80"
      >
        <SearchIcon className="size-4" aria-hidden />
        <span className="hidden flex-1 truncate text-left md:inline">{strings.nav.commandPalette}</span>
        <Kbd className="hidden md:inline-flex">{shortcut}</Kbd>
      </button>

      <SystemStatus />
    </header>
  );
}
