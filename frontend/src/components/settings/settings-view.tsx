"use client";

import * as React from "react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { KeyRoundIcon, UserRoundIcon, UsersIcon } from "lucide-react";

import { PageHeader } from "@/components/kb";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { strings } from "@/content/strings";
import { useSession } from "@/lib/session";

import { ApiKeysTab } from "./api-keys-tab";
import { ProfileTab } from "./profile-tab";
import { UsersTab } from "./users-tab";

const S = strings.settings;
type SettingsTab = "profile" | "api-keys" | "users";

/** Account settings. The Users tab exists only for admins (POST /api/v1/auth/users needs the admin role). */
export function SettingsView() {
  const { isAdmin } = useSession();
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const available: SettingsTab[] = isAdmin ? ["profile", "api-keys", "users"] : ["profile", "api-keys"];
  const requested = params.get("tab") as SettingsTab | null;
  const [tab, setTab] = React.useState<SettingsTab>(requested && available.includes(requested) ? requested : "profile");

  // Follow back/forward and links (e.g. the command palette) that change ?tab=.
  React.useEffect(() => {
    const next = requested && available.includes(requested) ? requested : "profile";
    setTab(next);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [requested, isAdmin]);

  function onTab(value: string) {
    const next = value as SettingsTab;
    setTab(next);
    const q = new URLSearchParams(params.toString());
    if (next === "profile") q.delete("tab");
    else q.set("tab", next);
    const qs = q.toString();
    router.replace(qs ? `${pathname}?${qs}` : pathname, { scroll: false });
  }

  return (
    <div className="grid grid-cols-[minmax(0,1fr)] gap-6">
      <PageHeader title={S.title} description={S.description} />
      <Tabs value={tab} onValueChange={onTab} className="gap-5">
        <div className="overflow-x-auto border-b border-glass-border">
          <TabsList variant="line" className="h-auto gap-1 p-0">
            {(
              [
                ["profile", S.tabs.profile, UserRoundIcon],
                ["api-keys", S.tabs.apiKeys, KeyRoundIcon],
                ["users", S.tabs.users, UsersIcon],
              ] as const
            )
              .filter(([id]) => available.includes(id))
              .map(([id, label, Icon]) => (
                <TabsTrigger
                  key={id}
                  value={id}
                  className="h-10 flex-none rounded-none px-3 after:bg-primary group-data-[orientation=horizontal]/tabs:after:bottom-0 data-[state=active]:text-foreground"
                >
                  <Icon aria-hidden /> {label}
                </TabsTrigger>
              ))}
          </TabsList>
        </div>
        <TabsContent value="profile">
          <ProfileTab />
        </TabsContent>
        <TabsContent value="api-keys">
          <ApiKeysTab />
        </TabsContent>
        {isAdmin && (
          <TabsContent value="users">
            <UsersTab />
          </TabsContent>
        )}
      </Tabs>
    </div>
  );
}
