# KacaBox frontend

The analyst UI for KacaBox: Next.js 15 (App Router), React 19, TypeScript, Tailwind CSS 4 and shadcn/ui
(Radix). It talks only to the FastAPI backend; it has no server-side state of its own.

```bash
npm ci
npm run dev        # http://localhost:3000
npm run build      # production build (what CI runs)
npm run start
```

`NEXT_PUBLIC_API_URL` points the UI at the API (default `http://localhost:8080`). It is read at build time.

## Layout

| Path | What lives there |
| --- | --- |
| `src/app/(auth)/login` | Sign-in page (no app shell) |
| `src/app/(app)/…` | Every signed-in page, inside the app shell: `/`, `/samples`, `/sample/[sha256]`, `/sample/[sha256]/print`, `/run/[runId]/cockpit`, `/system`, `/settings` |
| `src/app/not-found.tsx`, `(app)/error.tsx`, `global-error.tsx` | 404 page and error boundaries |
| `src/app/design` | Style guide. Served by `npm run dev`; in production only with `KACABOX_STYLE_GUIDE=1` |
| `src/components/ui` | shadcn/ui primitives (lightly adapted, see comments marked "KacaBox") |
| `src/components/kb` | KacaBox building blocks: panels, verdict and TLP badges, score ring, copy buttons |
| `src/components/{shell,overview,samples,report,cockpit,system,settings}` | One folder per area of the app |
| `src/content/strings.ts` | All user-facing text (English). Screens never hard-code copy |
| `src/lib` | API client and types, formatting, report and detonation helpers, session |

## Design tokens ("Glass Box")

All colors are CSS variables in `src/app/globals.css`: graphite surfaces, frosted `glass` / `glass-strong`
layers and one cyan accent. The severity colors (`malicious`, `suspicious`, `clean`, `info`, `unknown`) are
reserved for verdicts and indicators and always come with an icon or a label. TLP labels follow FIRST
TLP 2.0. A light "paper" palette (`.kb-paper`) is used by the printable report and by every page when printed.

## Accessibility (WCAG 2.2 AA)

- Landmarks on every page (banner, `Main` navigation, main), a "Skip to main content" link, `aria-current` on
  the active page, unique page titles.
- Text reaches 4.5:1 and form-field outlines 3:1 on every surface (`--field` token); focus rings reach 3:1 and
  never hide under the sticky top bar (`scroll-padding-top`).
- Pointer targets are at least 24 px. Pane dividers keep a 24 px hit area and have single-click presets in the
  cockpit's More actions menu, so nothing requires dragging.
- The remote desktop is reachable with Tab; Ctrl+Alt+Shift hands the keyboard back to the page.
- Single-key shortcuts (`/` search, `?` shortcut list) can be switched off in the shortcuts dialog.
- Reduced motion, Windows contrast themes (forced colors) and print are styled in `globals.css`.

When changing UI, run an axe scan and a keyboard pass (Tab, Shift+Tab, Esc) on the screen you touched.

## Keyboard shortcuts

| Keys | Action |
| --- | --- |
| Ctrl/⌘ + K, or `/` | Search or jump to a page |
| `?` | Show all shortcuts |
| Ctrl/⌘ + B | Show or hide the sidebar |
| Ctrl + Alt + Shift | Release the keyboard from the VM desktop |
| Arrow keys on a pane divider | Resize cockpit panes |

## Notes

- Fonts come from the `geist` npm package, so the UI makes no requests to font CDNs (air-gapped installs).
- `react-resizable-panels` is pinned to 4.15.3: later versions import `Activity` from React 19.2, while this
  app uses React 19.0.
- The session token is stored in `localStorage` (`kacabox_token`) and sent as a Bearer token; WebSockets
  (telemetry, VNC) pass it as `?token=`.
