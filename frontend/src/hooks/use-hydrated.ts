import { useSyncExternalStore } from "react";

const subscribe = () => () => {};

/**
 * True once the component runs in the browser after hydration.
 * Use it to render locale/timezone-dependent text (dates, relative times)
 * that would otherwise differ between the server render and the client.
 */
export function useHydrated(): boolean {
  return useSyncExternalStore(
    subscribe,
    () => true,
    () => false
  );
}
