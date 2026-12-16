import type { Metadata } from "next";
import { notFound } from "next/navigation";

import { StyleGuide } from "./style-guide";

export const metadata: Metadata = {
  title: "Design system — KacaBox",
  robots: { index: false, follow: false },
};

/**
 * Living style guide for the Glass Box design system.
 * Available in `npm run dev`; production builds include it only when built
 * with KACABOX_STYLE_GUIDE=1, so the deployed sandbox exposes no extra route.
 */
export default function DesignPage() {
  if (process.env.NODE_ENV === "production" && process.env.KACABOX_STYLE_GUIDE !== "1") {
    notFound();
  }
  return <StyleGuide />;
}
