"use client";

import * as React from "react";
import { CheckIcon, ClockIcon, InfoIcon, LogOutIcon } from "lucide-react";

import { Panel, StatusDot } from "@/components/kb";
import { RoleBadge, initialsOf } from "@/components/shell/nav-user";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Button } from "@/components/ui/button";
import { strings } from "@/content/strings";
import { getStoredToken } from "@/lib/api";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import { useSession } from "@/lib/session";

const S = strings.settings;

/** Reads `exp` from the stored JWT (no verification; the server checks it on every request). */
function tokenExpiry(): number | null {
  const token = getStoredToken();
  const part = token?.split(".")[1];
  if (!part) return null;
  try {
    const base64 = part
      .replace(/-/g, "+")
      .replace(/_/g, "/")
      .padEnd(Math.ceil(part.length / 4) * 4, "=");
    const payload = JSON.parse(atob(base64)) as { exp?: unknown };
    return typeof payload.exp === "number" ? payload.exp * 1000 : null;
  } catch {
    return null;
  }
}

export function ProfileTab() {
  const { user, role, signOut } = useSession();
  const [expiry, setExpiry] = React.useState<number | null>(null);
  const [now, setNow] = React.useState(() => Date.now());

  React.useEffect(() => {
    setExpiry(tokenExpiry());
    const t = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);

  if (!user || !role) return null;
  const name = user.full_name?.trim() || user.email;
  const expired = expiry !== null && expiry <= now;

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <Panel className="gap-5 p-5" aria-labelledby="profile-title">
        <div className="flex items-center gap-4">
          <Avatar className="size-14 rounded-xl">
            <AvatarFallback className="rounded-xl bg-primary/15 text-lg font-semibold text-primary">
              {initialsOf(user.full_name ?? "", user.email)}
            </AvatarFallback>
          </Avatar>
          <div className="grid min-w-0 gap-1">
            <h2 id="profile-title" className="truncate text-lg font-semibold">
              {name}
            </h2>
            <p className="truncate text-sm text-muted-foreground">{user.email}</p>
            <RoleBadge role={role} className="w-fit" />
          </div>
        </div>

        <dl className="grid gap-x-4 gap-y-2.5 text-sm sm:grid-cols-[10rem_minmax(0,1fr)]">
          <dt className="text-muted-foreground">{S.name}</dt>
          <dd className="min-w-0 break-words">{user.full_name || "—"}</dd>
          <dt className="text-muted-foreground">{S.email}</dt>
          <dd className="min-w-0 font-mono text-xs leading-5 break-all">{user.email}</dd>
          <dt className="text-muted-foreground">{S.role}</dt>
          <dd>{strings.roles[role]}</dd>
          <dt className="text-muted-foreground">{S.status}</dt>
          <dd>
            <StatusDot
              status={user.is_active ? "live" : "idle"}
              label={user.is_active ? S.active : S.inactive}
              pulse={false}
              className="text-sm text-foreground"
            />
          </dd>
          <dt className="text-muted-foreground">{S.memberSince}</dt>
          <dd>{formatDateTime(user.created_at)}</dd>
        </dl>

        <p className="flex gap-2 text-xs text-muted-foreground">
          <InfoIcon className="mt-px size-3.5 shrink-0" aria-hidden /> {S.profileNote}
        </p>
      </Panel>

      <div className="grid content-start gap-4">
        <Panel className="gap-3 p-5" aria-labelledby="perm-title">
          <h2 id="perm-title" className="text-sm font-semibold">
            {S.permissions}
          </h2>
          <ul className="grid gap-2 text-sm">
            {S.roleCan[role].map((line) => (
              <li key={line} className="flex gap-2">
                <CheckIcon className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden /> {line}
              </li>
            ))}
          </ul>
        </Panel>

        <Panel className="gap-3 p-5" aria-labelledby="session-title">
          <h2 id="session-title" className="text-sm font-semibold">
            {S.session}
          </h2>
          <p className="flex items-center gap-2 text-sm" data-testid="session-expiry">
            <ClockIcon className="size-4 text-muted-foreground" aria-hidden />
            {expiry === null
              ? S.sessionUnknown
              : expired
                ? S.sessionExpired
                : S.sessionExpires(formatDateTime(expiry), formatRelativeTime(expiry, new Date(now)))}
          </p>
          <p className="text-xs text-muted-foreground">{S.sessionNote}</p>
          <Button variant="outline" className="w-fit" onClick={signOut}>
            <LogOutIcon /> {S.signOut}
          </Button>
        </Panel>
      </div>
    </div>
  );
}
