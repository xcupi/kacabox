import { cn } from "@/lib/utils";

const CYAN = "oklch(0.8 0.125 208)";

/**
 * KacaBox mark: a transparent (glass) cube — all twelve edges visible, the
 * hidden ones dimmed — with a specimen at its core. "Kaca" (glass) + "box":
 * analysts see straight into what a sample does.
 */
export function BrandMark({ className, framed = true }: { className?: string; framed?: boolean }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" aria-hidden className={cn("size-8 shrink-0", className)}>
      {framed && (
        <rect x="0.5" y="0.5" width="31" height="31" rx="8" fill="oklch(0.8 0.125 208 / 0.07)" stroke="oklch(0.8 0.125 208 / 0.3)" />
      )}
      {/* faces */}
      <path d="M16 6.5 25 11.25 16 16 7 11.25Z" fill="oklch(0.8 0.125 208 / 0.22)" />
      <path d="M7 11.25 16 16v9.5l-9-4.75Z" fill="oklch(0.8 0.125 208 / 0.12)" />
      <path d="M25 11.25 16 16v9.5l9-4.75Z" fill="oklch(0.8 0.125 208 / 0.05)" />
      {/* hidden (back) edges seen through the glass */}
      <path d="M16 16V6.5M16 16l-9 4.75M16 16l9 4.75" stroke={CYAN} strokeOpacity="0.35" strokeWidth="1" strokeDasharray="1.6 1.4" />
      {/* visible edges */}
      <path
        d="M16 6.5 25 11.25v9.5L16 25.5l-9-4.75v-9.5Zm-9 4.75L16 16l9-4.75M16 16v9.5"
        stroke={CYAN}
        strokeWidth="1.3"
        strokeLinejoin="round"
      />
      {/* specimen */}
      <circle cx="16" cy="16" r="2.4" fill="oklch(0.8 0.125 208 / 0.25)" />
      <circle cx="16" cy="16" r="1.4" fill={CYAN} />
    </svg>
  );
}

/** Mark + wordmark, used in the app shell and on the sign-in page. */
export function BrandLogo({ className, showTag = true }: { className?: string; showTag?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5", className)}>
      <BrandMark />
      <span className="flex flex-col leading-none">
        <span className="text-[15px] font-semibold tracking-tight text-foreground">
          Kaca<span className="text-primary">Box</span>
        </span>
        {showTag && (
          <span className="mt-1 text-[10px] font-medium tracking-[0.16em] text-muted-foreground uppercase">
            SOC Sandbox
          </span>
        )}
      </span>
    </span>
  );
}
