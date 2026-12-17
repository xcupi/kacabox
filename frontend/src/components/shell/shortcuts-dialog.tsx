"use client";

import * as React from "react";
import { KeyboardIcon } from "lucide-react";

import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Kbd, KbdGroup } from "@/components/ui/kbd";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { strings } from "@/content/strings";
import { characterShortcutsEnabled, isTypingTarget, useCharacterShortcuts, useModKeyLabel } from "@/lib/shortcuts";

const S = strings.shortcuts;

interface ShortcutsContextValue {
  open: boolean;
  setOpen: (open: boolean) => void;
}

const ShortcutsContext = React.createContext<ShortcutsContextValue | null>(null);

export function useShortcutsDialog(): ShortcutsContextValue {
  const ctx = React.useContext(ShortcutsContext);
  if (!ctx) throw new Error("useShortcutsDialog must be used inside <ShortcutsProvider>");
  return ctx;
}

/** Holds the shortcuts dialog and its "?" key (single-key, so it can be switched off). */
export function ShortcutsProvider({ children }: { children: React.ReactNode }) {
  const [open, setOpen] = React.useState(false);

  React.useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key !== "?" || e.metaKey || e.ctrlKey || e.altKey || e.defaultPrevented) return;
      if (isTypingTarget(e.target) || !characterShortcutsEnabled()) return;
      // Leave "?" alone while another dialog or menu owns the keyboard.
      if (document.querySelector("[role=dialog], [role=alertdialog], [role=menu]")) return;
      e.preventDefault();
      setOpen(true);
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const value = React.useMemo(() => ({ open, setOpen }), [open]);
  return (
    <ShortcutsContext.Provider value={value}>
      {children}
      <ShortcutsDialog open={open} onOpenChange={setOpen} />
    </ShortcutsContext.Provider>
  );
}

function Keys({ keys }: { keys: string[] }) {
  return (
    <KbdGroup>
      {keys.map((k) => (
        <Kbd key={k} className="min-w-6 bg-white/[0.07] text-foreground">
          {k}
        </Kbd>
      ))}
    </KbdGroup>
  );
}

function Row({ label, keys, alt }: { label: string; keys: string[]; alt?: string[] }) {
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <dt className="min-w-0 text-sm text-muted-foreground">{label}</dt>
      <dd className="flex shrink-0 flex-wrap items-center justify-end gap-1.5 text-xs text-muted-foreground">
        <Keys keys={keys} />
        {alt && (
          <>
            <span>{S.or}</span>
            <Keys keys={alt} />
          </>
        )}
      </dd>
    </div>
  );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section aria-labelledby={`kbs-${title}`} className="min-w-0">
      <h3 id={`kbs-${title}`} className="mb-1 text-xs font-medium tracking-wide text-muted-foreground uppercase">
        {title}
      </h3>
      <dl className="divide-y divide-glass-border">{children}</dl>
    </section>
  );
}

function ShortcutsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const mod = useModKeyLabel();
  const [single, setSingle] = useCharacterShortcuts();

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[calc(100svh-2rem)] overflow-y-auto sm:max-w-2xl" data-testid="shortcuts-dialog">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <KeyboardIcon className="size-4 text-muted-foreground" aria-hidden /> {S.title}
          </DialogTitle>
          <DialogDescription>{S.description}</DialogDescription>
        </DialogHeader>

        <div className="grid gap-6 md:grid-cols-2">
          <Section title={S.general}>
            <Row label={S.search} keys={[mod, "K"]} />
            <Row label={S.searchSingle} keys={["/"]} />
            <Row label={S.showShortcuts} keys={["?"]} />
            <Row label={S.toggleSidebar} keys={[mod, "B"]} />
            <Row label={S.closeOverlay} keys={["Esc"]} />
            <Row label={S.skip} keys={["Tab"]} />
          </Section>
          <div className="grid content-start gap-6">
            <Section title={S.cockpit}>
              <Row label={S.vmFocus} keys={["Tab"]} />
              <Row label={S.releaseVm} keys={["Ctrl", "Alt", "Shift"]} />
              <Row label={S.resizePanes} keys={["←", "→"]} alt={["↑", "↓"]} />
            </Section>
            <Section title={S.lists}>
              <Row label={S.tree} keys={["↑", "↓"]} alt={["Home", "End"]} />
              <Row label={S.treeOpen} keys={["Enter"]} />
              <Row label={S.chart} keys={["←", "→"]} />
            </Section>
          </div>
        </div>

        <div className="flex items-start justify-between gap-4 rounded-lg border border-glass-border bg-white/[0.02] p-3">
          <div className="grid gap-1">
            <Label htmlFor="kbs-single">{S.singleKeyTitle}</Label>
            <p id="kbs-single-hint" className="text-xs text-muted-foreground">
              {S.singleKeyHint}
            </p>
          </div>
          <Switch
            id="kbs-single"
            checked={single}
            onCheckedChange={setSingle}
            aria-describedby="kbs-single-hint"
            data-testid="single-key-switch"
          />
        </div>
      </DialogContent>
    </Dialog>
  );
}
