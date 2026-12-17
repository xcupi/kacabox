import { cookies } from "next/headers";

import { AppShell } from "@/components/shell/app-shell";

/**
 * Every authenticated page renders inside the Glass Box app shell.
 * The sidebar's open/collapsed state is remembered in the `sidebar_state`
 * cookie (written by the sidebar component) so it survives reloads.
 */
export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const cookieStore = await cookies();
  const defaultOpen = cookieStore.get("sidebar_state")?.value !== "false";
  return <AppShell defaultOpen={defaultOpen}>{children}</AppShell>;
}
