import type { Metadata, Viewport } from "next";
import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";

import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import "./globals.css";

export const metadata: Metadata = {
  title: "KacaBox — Internal SOC Malware Analysis Sandbox",
  description: "Self-hosted Hybrid Malware Analysis Sandbox for SOC & Blue Team",
};

// Dark UI: browser chrome (mobile address bar, scrollbars, form controls) matches it.
export const viewport: Viewport = {
  themeColor: "#0b0c0f",
  colorScheme: "dark",
};

// Fonts come from the `geist` npm package (bundled at build time), so the UI
// never reaches out to a font CDN — important for air-gapped SOC deployments.
export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={`dark ${GeistSans.variable} ${GeistMono.variable}`}>
      <body className="min-h-screen bg-background font-sans text-foreground antialiased">
        <TooltipProvider delayDuration={200}>{children}</TooltipProvider>
        <Toaster position="bottom-right" />
      </body>
    </html>
  );
}
