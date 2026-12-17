import { Suspense } from "react";
import type { Metadata } from "next";

import { SettingsView } from "@/components/settings/settings-view";

export const metadata: Metadata = {
  title: "Settings — KacaBox",
};

export default function SettingsPage() {
  // useSearchParams() (the ?tab= state) needs a Suspense boundary.
  return (
    <Suspense>
      <SettingsView />
    </Suspense>
  );
}
