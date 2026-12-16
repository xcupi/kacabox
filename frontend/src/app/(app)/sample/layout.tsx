import { LegacyFrame } from "@/components/shell/legacy-frame";

export default function SampleLayout({ children }: { children: React.ReactNode }) {
  return <LegacyFrame>{children}</LegacyFrame>;
}
