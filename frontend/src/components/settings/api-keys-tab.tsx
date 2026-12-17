"use client";

import * as React from "react";
import { InfoIcon, KeyRoundIcon, PlusIcon, RotateCwIcon, TriangleAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton, Panel, StatusDot } from "@/components/kb";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyMedia, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { API_BASE, apiFetch, type ApiKeyCreated, type ApiKeyInfo } from "@/lib/api";
import { formatDateTime, formatRelativeTime } from "@/lib/format";
import { useSession } from "@/lib/session";

const S = strings.settings;

export function ApiKeysTab() {
  const { role } = useSession();
  const [keys, setKeys] = React.useState<ApiKeyInfo[] | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [open, setOpen] = React.useState(false);

  const load = React.useCallback(async () => {
    setError(null);
    try {
      const list = await apiFetch<ApiKeyInfo[]>("/api/v1/auth/api-keys");
      setKeys([...list].sort((a, b) => b.created_at.localeCompare(a.created_at)));
    } catch (err) {
      setError(err instanceof Error ? err.message : strings.errors.generic);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  return (
    <Panel className="@container/keys gap-0 overflow-hidden" aria-labelledby="keys-title">
      <header className="flex flex-col gap-3 border-b border-glass-border p-5 @lg/keys:flex-row @lg/keys:items-start @lg/keys:justify-between">
        <div className="grid gap-1">
          <h2 id="keys-title" className="text-base font-semibold">
            {S.apiKeys}
          </h2>
          <p className="max-w-2xl text-sm text-muted-foreground">
            {S.apiKeysDescription(role ? strings.roles[role] : "")}
          </p>
        </div>
        <Button onClick={() => setOpen(true)} className="shrink-0">
          <PlusIcon /> {S.createKey}
        </Button>
      </header>

      {error ? (
        <div className="flex flex-wrap items-center gap-3 p-5 text-sm">
          <span className="flex-1 text-destructive">{error}</span>
          <Button variant="outline" size="sm" onClick={() => void load()}>
            <RotateCwIcon /> {strings.actions.retry}
          </Button>
        </div>
      ) : keys === null ? (
        <div className="grid gap-2 p-5">
          <Skeleton className="h-8" />
          <Skeleton className="h-8" />
        </div>
      ) : keys.length === 0 ? (
        <Empty className="py-12">
          <EmptyHeader>
            <EmptyMedia variant="icon">
              <KeyRoundIcon />
            </EmptyMedia>
            <EmptyTitle>{S.keysEmpty}</EmptyTitle>
            <EmptyDescription>{S.keysEmptyBody}</EmptyDescription>
          </EmptyHeader>
          <EmptyContent>
            <Button variant="outline" onClick={() => setOpen(true)}>
              <PlusIcon /> {S.createKey}
            </Button>
          </EmptyContent>
        </Empty>
      ) : (
        <>
          <div className="hidden overflow-x-auto @2xl/keys:block">
            <table className="w-full text-sm" data-testid="api-keys-table">
              <thead className="text-left text-xs text-muted-foreground">
                <tr className="border-b border-glass-border">
                  <th scope="col" className="px-5 py-2.5 font-medium">
                    {S.colName}
                  </th>
                  <th scope="col" className="py-2.5 pr-4 font-medium">
                    {S.colKey}
                  </th>
                  <th scope="col" className="py-2.5 pr-4 font-medium">
                    {S.colCreated}
                  </th>
                  <th scope="col" className="py-2.5 pr-4 font-medium">
                    {S.colLastUsed}
                  </th>
                  <th scope="col" className="py-2.5 pr-5 font-medium">
                    {S.colStatus}
                  </th>
                </tr>
              </thead>
              <tbody>
                {keys.map((k) => (
                  <tr key={k.id} className="border-b border-glass-border/60 last:border-0">
                    <td className="px-5 py-3 font-medium">{k.name}</td>
                    <td className="py-3 pr-4 font-mono text-xs">{k.key_prefix}…</td>
                    <td className="py-3 pr-4 whitespace-nowrap">{formatDateTime(k.created_at)}</td>
                    <td className="py-3 pr-4 whitespace-nowrap text-muted-foreground">
                      {k.last_used_at ? formatRelativeTime(k.last_used_at) : S.never}
                    </td>
                    <td className="py-3 pr-5">
                      <StatusDot
                        status={k.is_active ? "live" : "idle"}
                        label={k.is_active ? S.active : S.inactive}
                        pulse={false}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ul className="grid divide-y divide-glass-border @2xl/keys:hidden">
            {keys.map((k) => (
              <li key={k.id} className="grid gap-1 px-5 py-3 text-sm">
                <div className="flex items-center justify-between gap-3">
                  <span className="truncate font-medium">{k.name}</span>
                  <StatusDot
                    status={k.is_active ? "live" : "idle"}
                    label={k.is_active ? S.active : S.inactive}
                    pulse={false}
                  />
                </div>
                <span className="font-mono text-xs">{k.key_prefix}…</span>
                <span className="text-xs text-muted-foreground">
                  {S.colCreated} {formatDateTime(k.created_at)} · {S.colLastUsed}{" "}
                  {k.last_used_at ? formatRelativeTime(k.last_used_at) : S.never.toLowerCase()}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      <footer className="flex gap-2 border-t border-glass-border px-5 py-3 text-xs text-muted-foreground">
        <InfoIcon className="mt-px size-3.5 shrink-0" aria-hidden /> {S.revokeNote}
      </footer>

      <CreateKeyDialog open={open} onOpenChange={setOpen} onCreated={() => void load()} />
    </Panel>
  );
}

function CreateKeyDialog({
  open,
  onOpenChange,
  onCreated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onCreated: () => void;
}) {
  const [name, setName] = React.useState("");
  const [touched, setTouched] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [created, setCreated] = React.useState<ApiKeyCreated | null>(null);

  // The plaintext key lives only in this dialog's state and is dropped when it closes.
  function close(next: boolean) {
    if (!next) {
      setCreated(null);
      setName("");
      setTouched(false);
      setError(null);
    }
    onOpenChange(next);
  }

  const trimmed = name.trim();
  const invalid = trimmed.length < 2 || trimmed.length > 100;

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setTouched(true);
    if (invalid) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<ApiKeyCreated>("/api/v1/auth/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: trimmed }),
      });
      setCreated(res);
      toast.success(S.keyCreatedToast);
      onCreated();
    } catch (err) {
      setError(err instanceof Error ? err.message : strings.errors.generic);
    } finally {
      setBusy(false);
    }
  }

  const example = created ? `curl -H "X-API-Key: ${created.api_key}" \\\n  "${API_BASE}/api/v1/samples?limit=5"` : "";

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="sm:max-w-lg">
        {created ? (
          <>
            <DialogHeader>
              <DialogTitle>{S.keyCreatedTitle}</DialogTitle>
              <DialogDescription>{created.name}</DialogDescription>
            </DialogHeader>
            <p className="flex gap-2 rounded-lg border border-suspicious/30 bg-suspicious/[0.08] p-3 text-sm">
              <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-suspicious" aria-hidden />
              {S.keyCreatedBody}
            </p>
            <div className="flex items-center gap-2 rounded-lg border border-glass-border bg-black/30 p-2 pl-3">
              <code className="min-w-0 flex-1 font-mono text-sm break-all" data-testid="new-api-key">
                {created.api_key}
              </code>
              <CopyButton value={created.api_key} label={`${strings.actions.copy} API key`} />
            </div>
            <div className="grid gap-1.5">
              <div className="flex items-center justify-between">
                <span className="text-xs text-muted-foreground">{S.keyUsage}</span>
                <CopyButton value={example} label={`${strings.actions.copy} ${S.keyUsage.toLowerCase()}`} />
              </div>
              <pre className="rounded-lg border border-glass-border bg-black/30 p-3 font-mono text-xs break-all whitespace-pre-wrap">
                {example}
              </pre>
            </div>
            <DialogFooter>
              <Button onClick={() => close(false)}>{S.keyDone}</Button>
            </DialogFooter>
          </>
        ) : (
          <form onSubmit={submit} className="grid gap-4" noValidate>
            <DialogHeader>
              <DialogTitle>{S.createKey}</DialogTitle>
              <DialogDescription>{S.keyNameHint}</DialogDescription>
            </DialogHeader>
            <div className="grid gap-1.5">
              <Label htmlFor="key-name">{S.keyName}</Label>
              <Input
                id="key-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                onBlur={() => setTouched(true)}
                placeholder={S.keyNamePlaceholder}
                maxLength={100}
                autoComplete="off"
                aria-invalid={touched && invalid ? true : undefined}
                aria-describedby={touched && invalid ? "key-name-error" : undefined}
                autoFocus
              />
              {touched && invalid && (
                <p id="key-name-error" className="text-xs text-destructive">
                  {S.keyNameTooShort}
                </p>
              )}
            </div>
            {error && (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => close(false)}>
                {strings.actions.cancel}
              </Button>
              <Button type="submit" disabled={busy}>
                {busy ? <Spinner /> : <KeyRoundIcon />} {S.createKeySubmit}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
