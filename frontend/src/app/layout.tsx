import type { Metadata } from "next";
import Link from "next/link";
import "./globals.css";

export const metadata: Metadata = {
  title: "KacaBox — Internal SOC Malware Analysis Sandbox",
  description: "Self-hosted Hybrid Malware Analysis Sandbox for SOC & Blue Team",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#0b0f19] text-slate-100 antialiased">
        <header className="border-b border-slate-800 bg-[#0f1629]/95 sticky top-0 z-30 backdrop-blur">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between">
            <Link href="/" className="flex items-center gap-2.5 font-semibold tracking-tight">
              <span className="inline-flex h-7 w-7 items-center justify-center rounded-md bg-cyan-500/15 border border-cyan-400/40 text-cyan-300 text-sm font-bold">
                KB
              </span>
              <span className="text-slate-100 text-base">KacaBox</span>
              <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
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
      </body>
    </html>
  );
}
