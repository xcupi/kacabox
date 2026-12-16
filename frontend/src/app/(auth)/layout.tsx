/** Unauthenticated pages (sign-in) render on the bare Glass Box backdrop, without the app shell. */
export default function AuthLayout({ children }: { children: React.ReactNode }) {
  return <div className="kb-backdrop min-h-svh">{children}</div>;
}
