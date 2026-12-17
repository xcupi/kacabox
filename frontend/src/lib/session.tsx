"use client";

import * as React from "react";
import { usePathname, useRouter } from "next/navigation";

import { ApiError, apiFetch, clearStoredToken, getStoredToken, type CurrentUser } from "@/lib/api";
import { clearRecent } from "@/lib/recent";
import { resetSubmitQueue } from "@/lib/submit-queue";

export type Role = "admin" | "analyst" | "readonly";

export type SessionStatus = "loading" | "authenticated" | "offline";

interface SessionValue {
  status: SessionStatus;
  user: CurrentUser | null;
  role: Role | null;
  /** Analysts and admins can submit, detonate, push, annotate and download samples. */
  canAnalyze: boolean;
  isAdmin: boolean;
  /** Message shown while the API cannot be reached. */
  error: string | null;
  retry: () => void;
  signOut: () => void;
}

const SessionContext = React.createContext<SessionValue | null>(null);

export type LoginReason = "expired" | "signed_out";

/**
 * Build a same-origin path to return to after sign-in. Anything that is not a
 * plain absolute path (protocol-relative, backslashes, other origins) falls
 * back to "/" so `next` can never be used as an open redirect.
 */
export function sanitizeNextPath(next: string | null | undefined): string {
  if (!next || typeof window === "undefined") return "/";
  if (!next.startsWith("/") || next.startsWith("//") || next.includes("\\")) return "/";
  try {
    const url = new URL(next, window.location.origin);
    if (url.origin !== window.location.origin || url.pathname.startsWith("/login")) return "/";
    return `${url.pathname}${url.search}${url.hash}`;
  } catch {
    return "/";
  }
}

export function loginHref(reason?: LoginReason, next?: string): string {
  const params = new URLSearchParams();
  if (reason) params.set("reason", reason);
  if (next && next !== "/") params.set("next", next);
  const query = params.toString();
  return query ? `/login?${query}` : "/login";
}

function normalizeRole(role: string | undefined): Role {
  if (role === "admin" || role === "analyst") return role;
  return "readonly";
}

/**
 * Guards every page inside the app shell: no token -> sign-in page; a token is
 * verified once against GET /api/v1/auth/me (a 401 there is handled by apiFetch,
 * which clears the token and redirects with reason=expired).
 */
export function SessionProvider({ children }: { children: React.ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [status, setStatus] = React.useState<SessionStatus>("loading");
  const [user, setUser] = React.useState<CurrentUser | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [attempt, setAttempt] = React.useState(0);

  React.useEffect(() => {
    let cancelled = false;
    if (!getStoredToken()) {
      const next = `${window.location.pathname}${window.location.search}${window.location.hash}`;
      router.replace(loginHref(undefined, next));
      return;
    }
    apiFetch<CurrentUser>("/api/v1/auth/me")
      .then((me) => {
        if (cancelled) return;
        setUser(me);
        setError(null);
        setStatus("authenticated");
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        if (err instanceof ApiError && err.status === 401) return; // redirecting to sign-in
        setUser(null);
        setError(err instanceof Error ? err.message : "Cannot reach the KacaBox API.");
        setStatus("offline");
      });
    return () => {
      cancelled = true;
    };
    // Re-verify only on explicit retry; route changes keep the session.
  }, [attempt, router]);

  // Follow a sign-out that happened in another tab (the token was removed there).
  React.useEffect(() => {
    function onStorage(e: StorageEvent) {
      if (e.key === "kacabox_token" && !e.newValue) {
        router.replace(loginHref("signed_out", pathname));
      }
    }
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, [pathname, router]);

  const value = React.useMemo<SessionValue>(() => {
    const role = user ? normalizeRole(user.role) : null;
    return {
      status,
      user,
      role,
      canAnalyze: role === "admin" || role === "analyst",
      isAdmin: role === "admin",
      error,
      retry: () => {
        setStatus("loading");
        setAttempt((n) => n + 1);
      },
      signOut: () => {
        clearStoredToken();
        clearRecent();
        resetSubmitQueue();
        router.replace(loginHref("signed_out"));
      },
    };
  }, [status, user, error, router]);

  return <SessionContext.Provider value={value}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionValue {
  const ctx = React.useContext(SessionContext);
  if (!ctx) throw new Error("useSession must be used inside <SessionProvider>");
  return ctx;
}
