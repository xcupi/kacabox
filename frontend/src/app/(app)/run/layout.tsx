import { LegacyFrame } from "@/components/shell/legacy-frame";

export default function RunLayout({ children }: { children: React.ReactNode }) {
  return <LegacyFrame>{children}</LegacyFrame>;
}
