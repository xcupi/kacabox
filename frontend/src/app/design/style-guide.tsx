import Link from "next/link";
import { ArrowLeftIcon } from "lucide-react";

import { BrandLogo, Panel, PanelContent } from "@/components/kb";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";

import { ButtonsAndBadges, FeedbackDemo, FormsDemo, IocAndFormatting, ScoreRings } from "./component-sections";
import { LiveEventsPreview, SampleHeaderPreview, SamplesTablePreview, StatsPreview } from "./preview-sections";
import { ColorTokens, Typography } from "./token-sections";

const SECTIONS = [
  { id: "preview", label: "Preview" },
  { id: "colors", label: "Colors" },
  { id: "type", label: "Typography" },
  { id: "components", label: "Components" },
  { id: "forms", label: "Forms" },
  { id: "feedback", label: "Feedback" },
  { id: "ioc", label: "IOC & formatting" },
] as const;

function Section({
  id,
  title,
  description,
  children,
}: {
  id: string;
  title: string;
  description?: string;
  children: React.ReactNode;
}) {
  return (
    <section id={id} className="scroll-mt-28 space-y-4">
      <div className="space-y-1">
        <h2 className="text-lg font-semibold tracking-tight text-foreground">{title}</h2>
        {description && <p className="max-w-3xl text-sm text-muted-foreground">{description}</p>}
      </div>
      {children}
    </section>
  );
}

export function StyleGuide() {
  return (
    <div className="kb-backdrop min-h-screen">
      <header className="glass-strong sticky top-0 z-40 border-b border-glass-border">
        <div className="mx-auto flex h-14 max-w-6xl items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-3">
            <BrandLogo />
            <Badge variant="outline" className="hidden rounded-md border-primary/30 text-primary sm:inline-flex">
              Design system · Phase 0
            </Badge>
          </div>
          <Button asChild variant="ghost" size="sm">
            <Link href="/">
              <ArrowLeftIcon /> Back to app
            </Link>
          </Button>
        </div>
        <nav aria-label="Style guide sections" className="mx-auto max-w-6xl overflow-x-auto px-4 sm:px-6">
          <ul className="flex gap-1 pb-2 text-sm">
            {SECTIONS.map((s) => (
              <li key={s.id}>
                <a
                  href={`#${s.id}`}
                  className="inline-flex h-8 items-center rounded-md px-3 whitespace-nowrap text-muted-foreground transition-colors hover:bg-white/5 hover:text-foreground"
                >
                  {s.label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
      </header>

      <main className="mx-auto max-w-6xl space-y-14 px-4 py-10 sm:px-6">
        <div className="max-w-3xl space-y-3">
          <p className="text-[11px] font-medium tracking-[0.16em] text-primary uppercase">Glass Box</p>
          <h1 className="text-3xl font-semibold tracking-tight text-foreground sm:text-4xl">
            See inside every sample.
          </h1>
          <p className="text-base text-muted-foreground">
            KacaBox means &ldquo;glass box&rdquo;. The interface follows the idea: layered translucent panels over a
            graphite base, one cyan accent for actions, and color reserved for what matters — the verdict. Everything
            on this page is a reusable building block; the app screens adopt them in Phases 1–5.
          </p>
        </div>

        <Section
          id="preview"
          title="Composition preview"
          description="How real screens will feel once rebuilt. Demo data only — nothing here calls the API."
        >
          <div className="space-y-4">
            <SampleHeaderPreview />
            <StatsPreview />
            <SamplesTablePreview />
            <LiveEventsPreview />
          </div>
        </Section>

        <Section
          id="colors"
          title="Color tokens"
          description="Defined once in globals.css as CSS variables (OKLCH). Every text color meets WCAG 2.2 AA (4.5:1) on the dark surfaces."
        >
          <Panel>
            <PanelContent className="pt-5">
              <ColorTokens />
            </PanelContent>
          </Panel>
        </Section>

        <Section
          id="type"
          title="Typography"
          description="Geist Sans for interface text and Geist Mono for hashes, IOCs, PIDs and numbers. Both ship inside the app — no font CDN, so it works air-gapped."
        >
          <Typography />
        </Section>

        <Section
          id="components"
          title="Components"
          description="shadcn/ui primitives (Radix-based, accessible by default) plus KacaBox-specific badges. Verdicts always combine color, icon and text."
        >
          <Panel>
            <PanelContent className="pt-1">
              <ButtonsAndBadges />
            </PanelContent>
          </Panel>
          <Panel>
            <PanelContent className="pt-5">
              <ScoreRings />
            </PanelContent>
          </Panel>
        </Section>

        <Section id="forms" title="Forms" description="Labels are always visible, and every control is reachable by keyboard.">
          <Panel>
            <PanelContent className="pt-5">
              <FormsDemo />
            </PanelContent>
          </Panel>
        </Section>

        <Section
          id="feedback"
          title="Feedback & overlays"
          description="Skeletons while loading, empty states with a next step, confirmations for anything destructive, and toasts for results."
        >
          <Panel>
            <PanelContent className="pt-5">
              <FeedbackDemo />
            </PanelContent>
          </Panel>
        </Section>

        <Section
          id="ioc"
          title="IOC & formatting"
          description="IOCs are shown defanged so they are safe to paste into tickets and chat. Copy works on plain-HTTP deployments too."
        >
          <Panel>
            <PanelContent className="pt-5">
              <IocAndFormatting />
            </PanelContent>
          </Panel>
        </Section>
      </main>
    </div>
  );
}
