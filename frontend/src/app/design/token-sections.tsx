import { TLP_LEVELS, TlpBadge } from "@/components/kb";
import { strings } from "@/content/strings";
import { cn } from "@/lib/utils";

interface SwatchProps {
  name: string;
  token: string;
  note?: string;
  className: string;
}

function Swatch({ name, token, note, className }: SwatchProps) {
  return (
    <div className="space-y-2">
      <div className={cn("h-14 rounded-lg border border-white/10", className)} />
      <div className="space-y-0.5">
        <div className="text-sm font-medium text-foreground">{name}</div>
        <code className="block font-mono text-[11px] text-muted-foreground">{token}</code>
        {note && <p className="text-xs text-muted-foreground">{note}</p>}
      </div>
    </div>
  );
}

function Group({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="space-y-3">
      <h3 className="text-xs font-semibold tracking-[0.14em] text-muted-foreground uppercase">{title}</h3>
      {children}
    </div>
  );
}

export function ColorTokens() {
  return (
    <div className="space-y-8">
      <Group title="Surfaces">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          <Swatch name="Background" token="--background" className="bg-background" note="Graphite base" />
          <Swatch name="Card" token="--card" className="bg-card" />
          <Swatch name="Popover" token="--popover" className="bg-popover" />
          <Swatch name="Muted" token="--muted" className="bg-muted" />
          <Swatch name="Glass" token="--glass" className="glass" note="Translucent + blur" />
          <Swatch name="Border" token="--border" className="bg-border" />
        </div>
      </Group>

      <Group title="Accent">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-6">
          <Swatch name="Primary" token="--primary" className="bg-primary" note="KacaBox cyan, actions & focus" />
          <Swatch name="Ring" token="--ring" className="bg-ring" />
          <Swatch name="Muted text" token="--muted-foreground" className="bg-muted-foreground" />
          <Swatch name="Foreground" token="--foreground" className="bg-foreground" />
          <Swatch name="Destructive" token="--destructive" className="bg-destructive" note="Irreversible actions" />
        </div>
      </Group>

      <Group title="Severity — reserved for verdicts and indicators">
        <div className="grid grid-cols-2 gap-4 sm:grid-cols-3 lg:grid-cols-5">
          <Swatch name={strings.verdict.malicious} token="--sev-malicious" className="bg-malicious" />
          <Swatch name={strings.verdict.suspicious} token="--sev-suspicious" className="bg-suspicious" />
          <Swatch name={strings.verdict.clean} token="--sev-clean" className="bg-clean" />
          <Swatch name="Info" token="--sev-info" className="bg-info" />
          <Swatch name={strings.verdict.unknown} token="--sev-unknown" className="bg-unknown" />
        </div>
      </Group>

      <Group title="TLP 2.0 (FIRST) — colored label on black">
        <div className="flex flex-wrap gap-2">
          {TLP_LEVELS.map((level) => (
            <TlpBadge key={level} tlp={level} />
          ))}
        </div>
      </Group>
    </div>
  );
}

const TYPE_SCALE = [
  { label: "Page title", spec: "24 / semibold / Geist Sans", className: "text-2xl font-semibold tracking-tight", sample: "Q4_Invoice_Bundle.zip" },
  { label: "Section title", spec: "18 / semibold", className: "text-lg font-semibold tracking-tight", sample: "Detonation results" },
  { label: "Panel title", spec: "14 / semibold", className: "text-sm font-semibold", sample: "Categorized indicators" },
  { label: "Body", spec: "14 / regular", className: "text-sm", sample: "The archive contains one PowerShell loader that reaches a staging server over HTTPS." },
  { label: "Caption", spec: "12 / regular / muted", className: "text-xs text-muted-foreground", sample: "Last analyzed 5 minutes ago by admin@soc.local" },
  { label: "Data (mono)", spec: "13 / Geist Mono", className: "font-mono text-[13px]", sample: "b83d9f160d1c4e2c84ef26f0cad12e76cac82c54ba6f1a021d43b93b81c74c93" },
  { label: "Numbers", spec: "Mono / tabular", className: "font-mono text-2xl font-semibold tabular-nums", sample: "1,284 · 213 · 70/100" },
];

export function Typography() {
  return (
    <div className="divide-y divide-glass-border overflow-hidden rounded-xl border border-glass-border">
      {TYPE_SCALE.map((row) => (
        <div key={row.label} className="grid gap-2 px-4 py-3 md:grid-cols-[180px_1fr] md:items-baseline">
          <div>
            <div className="text-sm font-medium text-foreground">{row.label}</div>
            <div className="font-mono text-[11px] text-muted-foreground">{row.spec}</div>
          </div>
          <div className={cn("min-w-0 break-all text-foreground", row.className)}>{row.sample}</div>
        </div>
      ))}
    </div>
  );
}
