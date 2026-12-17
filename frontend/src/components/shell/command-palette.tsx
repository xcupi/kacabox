"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import {
  ActivityIcon,
  CornerDownLeftIcon,
  FileSearchIcon,
  FlaskConicalIcon,
  HeartPulseIcon,
  KeyboardIcon,
  KeyRoundIcon,
  LayoutDashboardIcon,
  LogOutIcon,
  SearchIcon,
  SettingsIcon,
  UploadCloudIcon,
  UserPlusIcon,
} from "lucide-react";

import { VerdictDot } from "@/components/kb";
import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
  CommandSeparator,
} from "@/components/ui/command";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Kbd } from "@/components/ui/kbd";
import { Spinner } from "@/components/ui/spinner";
import { strings } from "@/content/strings";
import { apiFetch, type SampleSummary } from "@/lib/api";
import { truncateMiddle } from "@/lib/format";
import { useRecent } from "@/lib/recent";
import { useSession } from "@/lib/session";
import { characterShortcutsEnabled, isTypingTarget } from "@/lib/shortcuts";
import { requestSubmitFocus } from "@/lib/submit-queue";

import { useShortcutsDialog } from "./shortcuts-dialog";

interface PaletteContextValue {
  open: boolean;
  setOpen: (open: boolean) => void;
}

const PaletteContext = React.createContext<PaletteContextValue | null>(null);

export function useCommandPalette(): PaletteContextValue {
  const ctx = React.useContext(PaletteContext);
  if (!ctx) throw new Error("useCommandPalette must be used inside <CommandPaletteProvider>");
  return ctx;
}

/**
 * Holds the palette's open state and the global shortcuts: ⌘K / Ctrl+K
 * anywhere, "/" outside text fields (single-key, so it can be switched off in
 * the keyboard shortcuts dialog).
 */
export function CommandPaletteProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);

  React.useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      } else if (
        e.key === "/" &&
        !e.metaKey &&
        !e.ctrlKey &&
        !e.altKey &&
        !isTypingTarget(e.target) &&
        characterShortcutsEnabled()
      ) {
        e.preventDefault();
        setOpen(true);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const value = React.useMemo(() => ({ open, setOpen }), [open]);
  return (
    <PaletteContext.Provider value={value}>
      {children}
      <CommandPalette />
    </PaletteContext.Provider>
  );
}

const SHA256 = /^[a-f0-9]{64}$/i;

function useSampleSearch(query: string, enabled: boolean) {
  const [results, setResults] = React.useState<SampleSummary[]>([]);
  const [loading, setLoading] = React.useState(false);

  React.useEffect(() => {
    const q = query.trim();
    if (!enabled || q.length < 2) {
      setResults([]);
      setLoading(false);
      return;
    }
    const controller = new AbortController();
    setLoading(true);
    const timer = setTimeout(() => {
      const params = new URLSearchParams({ q, limit: "8" });
      apiFetch<SampleSummary[]>(`/api/v1/search?${params.toString()}`, { signal: controller.signal })
        .then((rows) => setResults(rows))
        .catch(() => setResults([]))
        .finally(() => {
          if (!controller.signal.aborted) setLoading(false);
        });
    }, 200);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query, enabled]);

  return { results, loading };
}

function matches(label: string, query: string): boolean {
  const q = query.trim().toLowerCase();
  return !q || label.toLowerCase().includes(q);
}

function CommandPalette() {
  const { open, setOpen } = useCommandPalette();
  const router = useRouter();
  const { canAnalyze, isAdmin, signOut } = useSession();
  const shortcuts = useShortcutsDialog();
  const recent = useRecent();
  const [query, setQuery] = React.useState("");
  const { results, loading } = useSampleSearch(query, open);
  // Some commands move focus themselves (e.g. to the dropzone); then the dialog must not restore it.
  const restoreFocus = React.useRef(true);

  React.useEffect(() => {
    if (!open) setQuery("");
  }, [open]);

  function run(action: () => void) {
    setOpen(false);
    action();
  }

  const q = query.trim();
  const hashJump = SHA256.test(q) && !results.some((r) => r.sha256.toLowerCase() === q.toLowerCase());

  const navItems = [
    { id: "overview", label: strings.nav.overview, icon: LayoutDashboardIcon, href: "/", show: true },
    { id: "samples", label: strings.nav.samples, icon: FlaskConicalIcon, href: "/samples", show: true },
    { id: "submit", label: strings.nav.submitSample, icon: UploadCloudIcon, href: "/#submit", show: canAnalyze },
    { id: "system", label: strings.nav.systemHealth, icon: HeartPulseIcon, href: "/system", show: true },
    { id: "settings", label: strings.nav.settings, icon: SettingsIcon, href: "/settings", show: true },
    { id: "api-keys", label: strings.nav.apiKeys, icon: KeyRoundIcon, href: "/settings?tab=api-keys", show: true },
    { id: "create-user", label: strings.nav.createUser, icon: UserPlusIcon, href: "/settings?tab=users", show: isAdmin },
  ].filter((item) => item.show && matches(item.label, q));
  // Shown once results are in, so Enter still opens the top result (cmdk selects the first item).
  const searchAll = q.length >= 2 && !SHA256.test(q) && !loading;

  const recentSamples = q ? [] : recent.samples.slice(0, 5);
  const recentRuns = q ? [] : recent.runs.slice(0, 3);
  const showSignOut = matches(strings.nav.signOut, q);
  const showShortcuts = matches(strings.nav.keyboardShortcuts, q);
  const nothing =
    !loading && results.length === 0 && !hashJump && !searchAll && navItems.length === 0 &&
    recentSamples.length === 0 && recentRuns.length === 0 && !showSignOut && !showShortcuts;

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent
        className="top-[18%] translate-y-0 gap-0 overflow-hidden p-0 sm:max-w-xl"
        showCloseButton={false}
        onCloseAutoFocus={(e) => {
          if (!restoreFocus.current) e.preventDefault();
          restoreFocus.current = true;
        }}
      >
        <DialogHeader className="sr-only">
          <DialogTitle>{strings.palette.title}</DialogTitle>
          <DialogDescription>{strings.palette.description}</DialogDescription>
        </DialogHeader>
        <Command
          shouldFilter={false}
          loop
          className="bg-transparent [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:tracking-wide [&_[cmdk-group-heading]]:text-muted-foreground [&_[cmdk-group-heading]]:uppercase [&_[cmdk-group]]:px-2 [&_[cmdk-input-wrapper]_svg]:size-5 [&_[cmdk-input]]:h-12 [&_[cmdk-item]]:px-2 [&_[cmdk-item]]:py-2.5"
        >
          <CommandInput value={query} onValueChange={setQuery} placeholder={strings.palette.placeholder} />
          <span className="sr-only" role="status">
            {q.length >= 2 && !loading ? strings.palette.resultsCount(results.length) : ""}
          </span>
          <CommandList className="max-h-[min(60vh,420px)]">
            {nothing && <CommandEmpty>{q.length < 2 ? strings.palette.searchHint : strings.palette.noResults}</CommandEmpty>}

            {hashJump && (
              <CommandGroup heading={strings.palette.samples}>
                <CommandItem value={`hash-${q}`} onSelect={() => run(() => router.push(`/sample/${q.toLowerCase()}`))}>
                  <FileSearchIcon />
                  <span className="truncate">
                    {strings.palette.openByHash}{" "}
                    <span className="font-mono text-muted-foreground">{truncateMiddle(q, 10, 10)}</span>
                  </span>
                </CommandItem>
              </CommandGroup>
            )}

            {q.length >= 2 && (loading || results.length > 0) && (
              <CommandGroup heading={strings.palette.samples}>
                {loading && results.length === 0 && (
                  <div className="flex items-center gap-2 px-2 py-3 text-sm text-muted-foreground">
                    <Spinner /> {strings.palette.searching}
                  </div>
                )}
                {results.map((s) => (
                  <CommandItem
                    key={s.sha256}
                    value={`sample-${s.sha256}`}
                    onSelect={() => run(() => router.push(`/sample/${s.sha256}`))}
                  >
                    <VerdictDot verdict={s.verdict} />
                    <div className="min-w-0 flex-1">
                      <div className="truncate font-medium">{s.filename}</div>
                      <div className="truncate font-mono text-xs text-muted-foreground">
                        {truncateMiddle(s.sha256, 12, 12)}
                      </div>
                    </div>
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">{s.threat_score}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}

            {searchAll && (
              <CommandGroup heading={results.length > 0 || loading ? undefined : strings.palette.samples}>
                <CommandItem
                  value={`search-all-${q}`}
                  onSelect={() => run(() => router.push(`/samples?q=${encodeURIComponent(q)}`))}
                >
                  <SearchIcon />
                  <span className="truncate">{strings.actions.searchAllFor(q)}</span>
                </CommandItem>
              </CommandGroup>
            )}

            {(recentSamples.length > 0 || recentRuns.length > 0) && (
              <CommandGroup heading={strings.palette.recent}>
                {recentSamples.map((s) => (
                  <CommandItem key={s.sha256} value={`recent-${s.sha256}`} onSelect={() => run(() => router.push(`/sample/${s.sha256}`))}>
                    <VerdictDot verdict={s.verdict} />
                    <span className="truncate">{s.filename}</span>
                    <span className="ml-auto font-mono text-xs text-muted-foreground">{truncateMiddle(s.sha256, 6, 6)}</span>
                  </CommandItem>
                ))}
                {recentRuns.map((r) => (
                  <CommandItem key={r.runId} value={`run-${r.runId}`} onSelect={() => run(() => router.push(`/run/${r.runId}/cockpit`))}>
                    <ActivityIcon className="text-primary" />
                    <span className="truncate">{r.filename}</span>
                    <span className="ml-auto text-xs text-muted-foreground">{strings.nav.liveCockpit}</span>
                  </CommandItem>
                ))}
              </CommandGroup>
            )}

            {navItems.length > 0 && (
              <>
                <CommandSeparator />
                <CommandGroup heading={strings.palette.navigate}>
                  {navItems.map((item) => (
                    <CommandItem
                      key={item.id}
                      value={`nav-${item.id}`}
                      onSelect={() => {
                        if (item.id === "submit") restoreFocus.current = false;
                        run(() => {
                          router.push(item.href);
                          if (item.id === "submit") window.setTimeout(requestSubmitFocus, 50);
                        });
                      }}
                    >
                      <item.icon />
                      {item.label}
                    </CommandItem>
                  ))}
                </CommandGroup>
              </>
            )}

            {showShortcuts && (
              <>
                <CommandSeparator />
                <CommandGroup heading={strings.palette.help}>
                  <CommandItem
                    value="keyboard-shortcuts"
                    onSelect={() => {
                      restoreFocus.current = false;
                      run(() => shortcuts.setOpen(true));
                    }}
                  >
                    <KeyboardIcon />
                    {strings.nav.keyboardShortcuts}
                  </CommandItem>
                </CommandGroup>
              </>
            )}

            {showSignOut && (
              <>
                <CommandSeparator />
                <CommandGroup heading={strings.palette.account}>
                  <CommandItem value="sign-out" onSelect={() => run(signOut)}>
                    <LogOutIcon />
                    {strings.nav.signOut}
                  </CommandItem>
                </CommandGroup>
              </>
            )}
          </CommandList>
          <div className="flex items-center justify-between gap-2 border-t border-glass-border px-3 py-2 text-[11px] text-muted-foreground">
            <span className="flex items-center gap-1.5">
              <Kbd>↑</Kbd>
              <Kbd>↓</Kbd> {strings.palette.toMove}
              <Kbd className="ml-2">
                <CornerDownLeftIcon className="size-3" aria-hidden />
                <span className="sr-only">Enter</span>
              </Kbd>{" "}
              {strings.palette.toOpen}
            </span>
            <span className="flex items-center gap-1.5">
              <Kbd>Esc</Kbd> {strings.palette.toClose}
            </span>
          </div>
        </Command>
      </DialogContent>
    </Dialog>
  );
}

/** Shortcut label for the search trigger: ⌘K on Apple platforms, Ctrl K elsewhere. */
export function usePaletteShortcutLabel(): string {
  const [label, setLabel] = React.useState("Ctrl K");
  React.useEffect(() => {
    if (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) setLabel("⌘K");
  }, []);
  return label;
}
