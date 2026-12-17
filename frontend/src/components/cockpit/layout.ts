import { strings } from "@/content/strings";

const S = strings.cockpit;

/**
 * Preset pane sizes (percent of each group) for the desktop cockpit: a
 * single-click alternative to dragging the dividers (WCAG 2.5.7).
 */
export const LAYOUT_PRESETS = {
  default: { label: S.layoutDefault, main: { work: 66, side: 34 }, left: { desktop: 58, telemetry: 42 } },
  desktop: { label: S.layoutDesktop, main: { work: 76, side: 24 }, left: { desktop: 72, telemetry: 28 } },
  telemetry: { label: S.layoutTelemetry, main: { work: 66, side: 34 }, left: { desktop: 30, telemetry: 70 } },
  side: { label: S.layoutSide, main: { work: 50, side: 50 }, left: { desktop: 58, telemetry: 42 } },
} as const;

export type LayoutPreset = keyof typeof LAYOUT_PRESETS;

export const LAYOUT_ORDER: LayoutPreset[] = ["default", "desktop", "telemetry", "side"];
