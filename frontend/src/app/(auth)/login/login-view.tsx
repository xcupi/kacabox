"use client";

import * as React from "react";
import { useRouter, useSearchParams } from "next/navigation";
import {
  CircleAlertIcon,
  CircleCheckIcon,
  EyeIcon,
  EyeOffIcon,
  InfoIcon,
  LogInIcon,
  TriangleAlertIcon,
} from "lucide-react";

import { BrandLogo, BrandMark, VerdictBadge } from "@/components/kb";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { ApiError, apiFetch, getStoredToken, setStoredToken, type CurrentUser, type LoginResponse } from "@/lib/api";
import { sanitizeNextPath } from "@/lib/session";

function messageFor(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 401) return strings.auth.invalidCredentials;
    if (err.status === 422) return strings.auth.invalidEmail;
    if (err.status === 0) return strings.errors.network;
    return err.message || strings.errors.generic;
  }
  return strings.errors.generic;
}

/** Decorative illustration for the brand panel: the glass box with findings floating around it. */
function HeroVisual() {
  return (
    <div aria-hidden className="relative mx-auto h-72 w-full max-w-md">
      <div className="absolute inset-0 rounded-full bg-[radial-gradient(closest-side,oklch(0.8_0.125_208/0.16),transparent)]" />
      <BrandMark framed={false} className="absolute top-1/2 left-1/2 size-56 -translate-x-1/2 -translate-y-1/2 drop-shadow-[0_0_24px_oklch(0.8_0.125_208/0.35)]" />
      <div className="glass absolute top-6 left-2 rounded-lg border border-glass-border px-3 py-2">
        <VerdictBadge verdict="malicious" score={70} />
      </div>
      <div className="glass absolute top-16 right-0 rounded-lg border border-glass-border px-3 py-2 font-mono text-xs text-primary">
        T1059.001 · PowerShell
      </div>
      <div className="glass absolute bottom-6 left-8 max-w-[15rem] truncate rounded-lg border border-glass-border px-3 py-2 font-mono text-xs text-muted-foreground">
        hxxps[://]c2-stage2[.]kacabox-demo[.]xyz
      </div>
    </div>
  );
}

export function LoginView() {
  const router = useRouter();
  const params = useSearchParams();
  const reason = params.get("reason");
  const nextParam = params.get("next");

  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
  const [capsLock, setCapsLock] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [submitting, setSubmitting] = React.useState(false);

  // Already signed in (valid token)? Skip the form.
  React.useEffect(() => {
    if (!getStoredToken()) return;
    let cancelled = false;
    apiFetch<CurrentUser>("/api/v1/auth/me")
      .then(() => {
        if (!cancelled) router.replace(sanitizeNextPath(nextParam));
      })
      .catch(() => {
        // Expired or unreachable: stay on the form (apiFetch already cleared an expired token).
      });
    return () => {
      cancelled = true;
    };
  }, [router, nextParam]);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await apiFetch<LoginResponse>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ email: email.trim(), password }),
      });
      setStoredToken(res.access_token);
      router.replace(sanitizeNextPath(nextParam));
    } catch (err) {
      setError(messageFor(err));
      setSubmitting(false);
    }
  }

  function trackCapsLock(e: React.KeyboardEvent<HTMLInputElement>) {
    setCapsLock(e.getModifierState?.("CapsLock") ?? false);
  }

  return (
    <div className="grid min-h-svh lg:grid-cols-[1.1fr_1fr]">
      {/* Brand panel */}
      <aside
        aria-label={strings.auth.aboutLabel}
        className="relative hidden flex-col justify-between overflow-hidden border-r border-glass-border p-10 lg:flex xl:p-14"
      >
        <BrandLogo />
        <div className="space-y-8">
          <HeroVisual />
          <div className="max-w-lg space-y-4">
            <p className="text-[11px] font-medium tracking-[0.16em] text-primary uppercase">{strings.auth.heroEyebrow}</p>
            <h2 className="text-4xl font-semibold tracking-tight text-foreground">{strings.auth.heroTitle}</h2>
            <p className="text-base text-muted-foreground">{strings.auth.heroBody}</p>
            <ul className="space-y-2 pt-2">
              {strings.auth.features.map((feature) => (
                <li key={feature} className="flex items-start gap-2.5 text-sm text-foreground/90">
                  <CircleCheckIcon className="mt-0.5 size-4 shrink-0 text-primary" aria-hidden />
                  {feature}
                </li>
              ))}
            </ul>
          </div>
        </div>
        <p className="flex items-center gap-2 text-xs text-muted-foreground">
          <TriangleAlertIcon className="size-3.5 text-suspicious" aria-hidden />
          {strings.auth.authorizedOnly}
        </p>
      </aside>

      {/* Sign-in form */}
      <main className="flex items-center justify-center px-4 py-10 sm:px-10">
        <div className="w-full max-w-sm space-y-6">
          <BrandLogo className="lg:hidden" />
          <div className="space-y-1.5">
            <h1 className="text-2xl font-semibold tracking-tight text-foreground">{strings.auth.title}</h1>
            <p className="text-sm text-muted-foreground">{strings.auth.subtitle}</p>
          </div>

          {reason === "expired" && !error && (
            <p role="status" className="flex items-start gap-2 rounded-lg border border-suspicious/30 bg-suspicious/10 px-3 py-2.5 text-sm text-suspicious">
              <InfoIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
              {strings.auth.sessionExpired}
            </p>
          )}
          {reason === "signed_out" && !error && (
            <p role="status" className="flex items-start gap-2 rounded-lg border border-info/30 bg-info/10 px-3 py-2.5 text-sm text-info">
              <InfoIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
              {strings.auth.signedOut}
            </p>
          )}
          {error && (
            <p role="alert" className="flex items-start gap-2 rounded-lg border border-malicious/30 bg-malicious/10 px-3 py-2.5 text-sm text-malicious">
              <CircleAlertIcon className="mt-0.5 size-4 shrink-0" aria-hidden />
              {error}
            </p>
          )}

          <form onSubmit={onSubmit} noValidate className="glass space-y-5 rounded-xl border border-glass-border p-6">
            <div className="space-y-2">
              <Label htmlFor="login-email">{strings.auth.email}</Label>
              <Input
                id="login-email"
                name="email"
                type="email"
                inputMode="email"
                autoComplete="username"
                autoFocus
                required
                placeholder="analyst@soc.local"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                aria-invalid={error === strings.auth.invalidEmail || undefined}
                className="h-10"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="login-password">{strings.auth.password}</Label>
              <div className="relative">
                <Input
                  id="login-password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyDown={trackCapsLock}
                  onKeyUp={trackCapsLock}
                  aria-invalid={error === strings.auth.invalidCredentials || undefined}
                  aria-describedby={capsLock ? "login-capslock" : undefined}
                  className="h-10 pr-10"
                />
                <Button
                  type="button"
                  variant="ghost"
                  size="icon-sm"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? strings.auth.hidePassword : strings.auth.showPassword}
                  aria-pressed={showPassword}
                  className="absolute top-1/2 right-1 -translate-y-1/2 text-muted-foreground hover:text-foreground"
                >
                  {showPassword ? <EyeOffIcon /> : <EyeIcon />}
                </Button>
              </div>
              {capsLock && (
                <p id="login-capslock" className="flex items-center gap-1.5 text-xs text-suspicious">
                  <TriangleAlertIcon className="size-3.5" aria-hidden />
                  {strings.auth.capsLock}
                </p>
              )}
            </div>
            <Button type="submit" className="h-10 w-full" disabled={submitting || !email || !password}>
              {submitting ? <Spinner /> : <LogInIcon />}
              {submitting ? strings.auth.submitting : strings.auth.submit}
            </Button>
          </form>

          <p className="text-xs text-muted-foreground lg:hidden">{strings.auth.authorizedOnly}</p>
        </div>
      </main>
    </div>
  );
}
