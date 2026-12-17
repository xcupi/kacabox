"use client";

import * as React from "react";
import { EyeIcon, EyeOffIcon, InfoIcon, UserPlusIcon, WandSparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton, Panel } from "@/components/kb";
import { RoleBadge } from "@/components/shell/nav-user";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { ApiError, apiFetch, type CurrentUser } from "@/lib/api";
import { formatDateTime } from "@/lib/format";
import type { Role } from "@/lib/session";
import { cn } from "@/lib/utils";

const S = strings.settings;
const ROLES: Role[] = ["analyst", "readonly", "admin"];
/** Same rule as the backend (SOC_EMAIL_PATTERN). */
const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const ALPHABET = {
  lower: "abcdefghijkmnopqrstuvwxyz",
  upper: "ABCDEFGHJKLMNPQRSTUVWXYZ",
  digit: "23456789",
  symbol: "!@#$%^&*-_=+?",
};

function randomIndex(max: number): number {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return buf[0] % max;
}

/** 18 characters from all four classes, without look-alikes (0/O, 1/l/I). */
export function generatePassword(length = 18): string {
  const sets = Object.values(ALPHABET);
  const all = sets.join("");
  const chars = sets.map((set) => set[randomIndex(set.length)]);
  while (chars.length < length) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

export function passwordStrength(pw: string): "weak" | "fair" | "strong" | null {
  if (!pw) return null;
  const classes = [/[a-z]/, /[A-Z]/, /\d/, /[^a-zA-Z\d]/].filter((r) => r.test(pw)).length;
  if (pw.length >= 14 && classes >= 3) return "strong";
  if (pw.length >= 10 && classes >= 2) return "fair";
  return "weak";
}

interface FormState {
  fullName: string;
  email: string;
  role: Role;
  password: string;
}

const EMPTY: FormState = { fullName: "", email: "", role: "analyst", password: "" };

export function UsersTab() {
  const [form, setForm] = React.useState<FormState>(EMPTY);
  const [showPassword, setShowPassword] = React.useState(false);
  const [submitted, setSubmitted] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [emailTaken, setEmailTaken] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [created, setCreated] = React.useState<CurrentUser[]>([]);

  const email = form.email.trim().toLowerCase();
  const emailProblem = !EMAIL.test(email) ? S.emailInvalid : emailTaken === email ? S.userExists : null;
  const passwordProblem = form.password.length < 8 ? S.passwordTooShort : null;
  const strength = passwordStrength(form.password);

  function set<K extends keyof FormState>(key: K, value: FormState[K]) {
    setForm((f) => ({ ...f, [key]: value }));
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setSubmitted(true);
    setError(null);
    if (emailProblem || passwordProblem) return;
    setBusy(true);
    try {
      const user = await apiFetch<CurrentUser>("/api/v1/auth/users", {
        method: "POST",
        body: JSON.stringify({
          email,
          full_name: form.fullName.trim() || "SOC Analyst",
          password: form.password,
          role: form.role,
        }),
      });
      toast.success(S.userCreated(user.email));
      setCreated((list) => [user, ...list]);
      setForm((f) => ({ ...EMPTY, role: f.role }));
      setShowPassword(false);
      setSubmitted(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) setEmailTaken(email);
      else setError(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setBusy(false);
    }
  }

  const showEmailProblem = (submitted || emailTaken === email) && emailProblem;
  const showPasswordProblem = submitted && passwordProblem;

  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_22rem]">
      <Panel className="p-5" aria-labelledby="new-user-title">
        <form onSubmit={submit} className="grid gap-5" noValidate>
          <div className="grid gap-1">
            <h2 id="new-user-title" className="text-base font-semibold">
              {S.createUser}
            </h2>
            <p className="text-sm text-muted-foreground">{S.createUserDescription}</p>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="grid gap-1.5">
              <Label htmlFor="user-name">{S.fullName}</Label>
              <Input
                id="user-name"
                value={form.fullName}
                onChange={(e) => set("fullName", e.target.value)}
                placeholder={S.fullNamePlaceholder}
                maxLength={120}
                autoComplete="off"
              />
            </div>
            <div className="grid gap-1.5">
              <Label htmlFor="user-email">{S.userEmail}</Label>
              <Input
                id="user-email"
                type="email"
                value={form.email}
                onChange={(e) => set("email", e.target.value)}
                placeholder={S.userEmailPlaceholder}
                maxLength={255}
                autoComplete="off"
                spellCheck={false}
                aria-invalid={showEmailProblem ? true : undefined}
                aria-describedby={showEmailProblem ? "user-email-error" : undefined}
              />
              {showEmailProblem && (
                <p id="user-email-error" className="text-xs text-destructive">
                  {emailProblem}
                </p>
              )}
            </div>
          </div>

          <fieldset className="grid gap-2">
            <legend className="mb-2 text-sm font-medium">{S.role}</legend>
            <RadioGroup
              value={form.role}
              onValueChange={(v) => set("role", v as Role)}
              className="grid gap-2 sm:grid-cols-3"
              aria-label={S.role}
            >
              {ROLES.map((r) => (
                <Label
                  key={r}
                  htmlFor={`role-${r}`}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-lg border p-3 font-normal transition-colors",
                    form.role === r
                      ? "border-primary/60 bg-primary/[0.08]"
                      : "border-glass-border bg-white/[0.02] hover:bg-white/[0.04]",
                  )}
                >
                  <RadioGroupItem id={`role-${r}`} value={r} className="mt-0.5" />
                  <span className="grid gap-1">
                    <span className="text-sm font-medium text-foreground">{strings.roles[r]}</span>
                    <span className="text-xs text-muted-foreground">{S.roleDescriptions[r]}</span>
                  </span>
                </Label>
              ))}
            </RadioGroup>
          </fieldset>

          <div className="grid gap-1.5">
            <Label htmlFor="user-password">{S.password}</Label>
            <div className="flex gap-2">
              <div className="relative flex-1">
                <Input
                  id="user-password"
                  type={showPassword ? "text" : "password"}
                  value={form.password}
                  onChange={(e) => set("password", e.target.value)}
                  autoComplete="new-password"
                  spellCheck={false}
                  className="pr-10 font-mono"
                  aria-invalid={showPasswordProblem ? true : undefined}
                  aria-describedby={
                    showPasswordProblem ? "user-password-hint user-password-error" : "user-password-hint"
                  }
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? S.hidePassword : S.showPassword}
                  aria-pressed={showPassword}
                  className="absolute top-1/2 right-1.5 flex size-7 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
                >
                  {showPassword ? <EyeOffIcon className="size-4" /> : <EyeIcon className="size-4" />}
                </button>
              </div>
              <Button
                type="button"
                variant="outline"
                onClick={() => {
                  set("password", generatePassword());
                  setShowPassword(true);
                }}
              >
                <WandSparklesIcon /> {S.generate}
              </Button>
              {form.password && <CopyButton value={form.password} label={S.copyPassword} size="icon" />}
            </div>
            {strength && (
              <div className="flex items-center gap-2" data-testid="password-strength" data-strength={strength}>
                <div className="flex gap-1" aria-hidden>
                  {[0, 1, 2].map((i) => (
                    <span
                      key={i}
                      className={cn(
                        "h-1 w-8 rounded-full",
                        i <= ["weak", "fair", "strong"].indexOf(strength)
                          ? strength === "strong"
                            ? "bg-clean"
                            : strength === "fair"
                              ? "bg-primary"
                              : "bg-suspicious"
                          : "bg-white/10",
                      )}
                    />
                  ))}
                </div>
                <span className="text-xs text-muted-foreground">{S.strength[strength]}</span>
              </div>
            )}
            <p id="user-password-hint" className="text-xs text-muted-foreground">
              {S.passwordHint}
            </p>
            {showPasswordProblem && (
              <p id="user-password-error" className="text-xs text-destructive">
                {passwordProblem}
              </p>
            )}
          </div>

          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}

          <div>
            <Button type="submit" disabled={busy}>
              {busy ? <Spinner /> : <UserPlusIcon />} {S.createUserSubmit}
            </Button>
          </div>
        </form>
      </Panel>

      <div className="grid content-start gap-4">
        {created.length > 0 && (
          <Panel className="gap-3 p-5" aria-labelledby="created-title">
            <h2 id="created-title" className="text-sm font-semibold">
              {S.createdThisSession}
            </h2>
            <ul className="grid gap-3" data-testid="created-users">
              {created.map((u) => (
                <li key={u.id} className="grid gap-1 text-sm">
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate font-medium">{u.full_name}</span>
                    <RoleBadge role={(u.role as Role) ?? "readonly"} />
                  </div>
                  <span className="truncate font-mono text-xs text-muted-foreground">{u.email}</span>
                  <span className="text-xs text-muted-foreground">{formatDateTime(u.created_at)}</span>
                </li>
              ))}
            </ul>
          </Panel>
        )}
        <p className="flex gap-2 text-xs text-muted-foreground">
          <InfoIcon className="mt-px size-3.5 shrink-0" aria-hidden /> {S.usersNote}
        </p>
      </div>
    </div>
  );
}
