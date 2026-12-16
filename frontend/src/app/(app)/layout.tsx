import Link from "next/link";

/**
 * Legacy shell for the pre-revamp pages.
 *
 * Phase 0 only moves the original header here so the new design system can
 * live alongside the old pages without changing how they look. Phase 1
 * replaces this file with the new Glass Box app shell.
 */
export default function LegacyAppLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="kb-legacy min-h-screen bg-[#0b0f19] text-slate-100">
      <header className="border-b border-slate-800 bg-[#0f1629]/95 sticky top-0 z-30 backdrop-blur-sm">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between">
          <Link href="/" className="flex items-center gap-2.5 font-semibold tracking-tight">
            <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-cyan-500/15 border border-cyan-400/40 text-cyan-300 text-sm font-bold">
              KB
            </span>
            <span className="text-slate-100 text-base">KacaBox</span>
            <span className="text-[11px] px-2 py-0.5 rounded-sm bg-slate-800 text-cyan-300 border border-slate-700">
              SOC Sandbox
            </span>
          </Link>
          <nav className="flex items-center gap-5 text-sm text-slate-300">
            <Link href="/" className="hover:text-cyan-300 transition">
              Dashboard &amp; Search
            </Link>
            <Link href="/login" className="hover:text-cyan-300 transition">
              Account / Login
            </Link>
          </nav>
        </div>
      </header>
      <main className="max-w-7xl mx-auto px-4 sm:px-6 py-6">{children}</main>
    </div>
  );
}
