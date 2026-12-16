/**
 * Wraps screens that have not been rebuilt yet. `.kb-legacy` (globals.css)
 * restores their original Tailwind v3 typography until their own phase
 * replaces them: the sample report in Phase 3, the live cockpit in Phase 4.
 */
export function LegacyFrame({ children }: { children: React.ReactNode }) {
  return <div className="kb-legacy text-slate-100">{children}</div>;
}
