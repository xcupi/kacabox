"use client";

import * as React from "react";

/**
 * Single-key shortcuts ("/" opens search, "?" lists shortcuts) can fire by
 * accident for speech-input users, so they can be switched off (WCAG 2.1.4).
 * The choice is per browser; modifier shortcuts such as Ctrl/⌘+K always work.
 */
const STORAGE_KEY = "kacabox_char_shortcuts_v1";
const EVENT = "kacabox:char-shortcuts";

export function characterShortcutsEnabled(): boolean {
  try {
    return window.localStorage.getItem(STORAGE_KEY) !== "off";
  } catch {
    return true;
  }
}

export function setCharacterShortcutsEnabled(on: boolean) {
  try {
    window.localStorage.setItem(STORAGE_KEY, on ? "on" : "off");
  } catch {
    // Storage blocked: the setting only lasts for this page view.
  }
  window.dispatchEvent(new Event(EVENT));
}

function subscribe(onChange: () => void) {
  window.addEventListener(EVENT, onChange);
  window.addEventListener("storage", onChange);
  return () => {
    window.removeEventListener(EVENT, onChange);
    window.removeEventListener("storage", onChange);
  };
}

export function useCharacterShortcuts(): [boolean, (on: boolean) => void] {
  const enabled = React.useSyncExternalStore(subscribe, characterShortcutsEnabled, () => true);
  return [enabled, setCharacterShortcutsEnabled];
}

/** True when a key press is meant for a text field, not for a page shortcut. */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || target.isContentEditable) return true;
  // The remote desktop receives every key while it has focus.
  return target.closest("[data-vnc-screen]") !== null;
}

/** "⌘" on Apple platforms, "Ctrl" elsewhere (decided after mount to keep SSR markup stable). */
export function useModKeyLabel(): string {
  const [label, setLabel] = React.useState("Ctrl");
  React.useEffect(() => {
    if (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)) setLabel("⌘");
  }, []);
  return label;
}
