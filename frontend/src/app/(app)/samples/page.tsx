import { Suspense } from "react";
import type { Metadata } from "next";

import { SamplesView } from "@/components/samples/samples-view";

export const metadata: Metadata = {
  title: "Samples — KacaBox",
};

export default function SamplesPage() {
  // useSearchParams() needs a Suspense boundary.
  return (
    <Suspense>
      <SamplesView />
    </Suspense>
  );
}
