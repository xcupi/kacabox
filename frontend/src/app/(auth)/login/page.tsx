import type { Metadata } from "next";
import { Suspense } from "react";

import { LoginView } from "./login-view";

export const metadata: Metadata = {
  title: "Sign in — KacaBox",
};

export default function LoginPage() {
  // LoginView reads ?next= and ?reason= with useSearchParams, which needs a Suspense boundary.
  return (
    <Suspense>
      <LoginView />
    </Suspense>
  );
}
