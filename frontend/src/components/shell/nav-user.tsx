"use client";

import Link from "next/link";
import { ChevronsUpDownIcon, KeyboardIcon, KeyRoundIcon, LogOutIcon, SettingsIcon, ShieldCheckIcon } from "lucide-react";

import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import { Skeleton } from "@/components/ui/skeleton";
import { strings } from "@/content/strings";
import { useSession, type Role } from "@/lib/session";
import { cn } from "@/lib/utils";

import { useShortcutsDialog } from "./shortcuts-dialog";

const ROLE_STYLE: Record<Role, string> = {
  admin: "border-primary/35 bg-primary/10 text-primary",
  analyst: "border-info/35 bg-info/10 text-info",
  readonly: "border-unknown/35 bg-unknown/10 text-unknown",
};

export function initialsOf(name: string, email: string): string {
  const source = name.trim() || email.split("@")[0];
  const parts = source.split(/[\s._-]+/).filter(Boolean);
  const letters = parts.length > 1 ? `${parts[0][0]}${parts[1][0]}` : source.slice(0, 2);
  return letters.toUpperCase();
}

export function RoleBadge({ role, className }: { role: Role; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex h-5 items-center gap-1 rounded-sm border px-1.5 text-[11px] font-medium",
        ROLE_STYLE[role],
        className
      )}
    >
      <ShieldCheckIcon className="size-3" aria-hidden />
      {strings.roles[role]}
    </span>
  );
}

/** Signed-in user, role and sign-out, pinned to the sidebar footer. */
export function NavUser() {
  const { user, role, status, signOut } = useSession();
  const { isMobile } = useSidebar();
  const shortcuts = useShortcutsDialog();

  if (status !== "authenticated" || !user || !role) {
    return (
      <div className="flex items-center gap-2 p-2" aria-hidden>
        <Skeleton className="size-8 rounded-lg" />
        <div className="flex-1 space-y-1.5 group-data-[collapsible=icon]:hidden">
          <Skeleton className="h-3 w-24" />
          <Skeleton className="h-3 w-16" />
        </div>
      </div>
    );
  }

  const displayName = user.full_name?.trim() || user.email;
  const initials = initialsOf(user.full_name ?? "", user.email);

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <SidebarMenuButton
              size="lg"
              tooltip={displayName}
              className="data-[state=open]:bg-sidebar-accent data-[state=open]:text-sidebar-accent-foreground"
            >
              <Avatar className="size-8 rounded-lg">
                <AvatarFallback className="rounded-lg bg-primary/15 text-xs font-semibold text-primary">
                  {initials}
                </AvatarFallback>
              </Avatar>
              <div className="grid flex-1 text-left text-sm leading-tight">
                <span className="truncate font-medium">{displayName}</span>
                <span className="truncate text-xs text-muted-foreground">{strings.roles[role]}</span>
              </div>
              <ChevronsUpDownIcon className="ml-auto size-4 text-muted-foreground" aria-hidden />
            </SidebarMenuButton>
          </DropdownMenuTrigger>
          <DropdownMenuContent
            className="w-(--radix-dropdown-menu-trigger-width) min-w-60 rounded-lg"
            side={isMobile ? "bottom" : "right"}
            align="end"
            sideOffset={6}
          >
            <DropdownMenuLabel className="p-0 font-normal">
              <div className="flex items-center gap-2.5 px-2 py-2 text-left text-sm">
                <Avatar className="size-9 rounded-lg">
                  <AvatarFallback className="rounded-lg bg-primary/15 text-xs font-semibold text-primary">
                    {initials}
                  </AvatarFallback>
                </Avatar>
                <div className="grid min-w-0 flex-1 leading-tight">
                  <span className="truncate font-medium text-foreground">{displayName}</span>
                  <span className="truncate text-xs text-muted-foreground">{user.email}</span>
                </div>
              </div>
              <div className="px-2 pb-2">
                <RoleBadge role={role} />
              </div>
            </DropdownMenuLabel>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              <DropdownMenuItem asChild>
                <Link href="/settings">
                  <SettingsIcon />
                  {strings.nav.settings}
                </Link>
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <Link href="/settings?tab=api-keys">
                  <KeyRoundIcon />
                  {strings.nav.apiKeys}
                </Link>
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => shortcuts.setOpen(true)}>
                <KeyboardIcon />
                {strings.nav.keyboardShortcuts}
                <span className="ml-auto font-mono text-xs text-muted-foreground" aria-hidden>
                  ?
                </span>
              </DropdownMenuItem>
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuGroup>
              <DropdownMenuItem onSelect={signOut}>
                <LogOutIcon />
                {strings.nav.signOut}
              </DropdownMenuItem>
            </DropdownMenuGroup>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
