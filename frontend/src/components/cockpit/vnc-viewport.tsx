"use client";

import * as React from "react";
import {
  CameraIcon,
  DownloadIcon,
  EyeIcon,
  FilmIcon,
  KeyboardIcon,
  MaximizeIcon,
  MinimizeIcon,
  MonitorIcon,
  MonitorOffIcon,
  PlayIcon,
  RefreshCwIcon,
  ServerCogIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { toast } from "sonner";

import { StatusDot } from "@/components/kb";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Spinner } from "@/components/ui/spinner";
import { Toggle } from "@/components/ui/toggle";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { strings } from "@/content/strings";
import { API_BASE, apiFetch, getStoredToken } from "@/lib/api";
import { downloadBlob, fetchFile } from "@/lib/download";
import { cn } from "@/lib/utils";

import type { CockpitSnapshot, SessionPhase } from "./types";

const S = strings.cockpit;
const RETRY_STEPS_S = [5, 10, 20, 30];

type VncStatus = "idle" | "connecting" | "connected" | "disconnected";

interface RfbLike {
  viewOnly: boolean;
  sendCtrlAltDel: () => void;
  toBlob: (cb: (blob: Blob | null) => void, type?: string) => void;
  disconnect: () => void;
}

interface VncViewportProps {
  snap: CockpitSnapshot;
  phase: SessionPhase;
  canAnalyze: boolean;
  /** Opens the run details (host output) from the failure state. */
  onShowDetails?: () => void;
  className?: string;
}

/**
 * Guest desktop over noVNC (authenticated WebSocket bridge), with automatic
 * reconnects while the session is live. Ended sessions show their MP4
 * recording, which is fetched with the session token.
 */
export function VncViewport({ snap, phase, canAnalyze, onShowDetails, className }: VncViewportProps) {
  const { run } = snap;
  const active =
    run.execution_mode === "interactive" &&
    !!snap.vnc_ws_path &&
    (phase === "live" || phase === "overtime" || phase === "starting");

  const wrapperRef = React.useRef<HTMLElement>(null);
  const screenRef = React.useRef<HTMLDivElement>(null);
  const rfbRef = React.useRef<RfbLike | null>(null);
  const [status, setStatus] = React.useState<VncStatus>("idle");
  const [attempt, setAttempt] = React.useState(0);
  const [retryIn, setRetryIn] = React.useState<number | null>(null);
  const [desktopName, setDesktopName] = React.useState<string | null>(null);
  const [viewOnlyPref, setViewOnlyPref] = React.useState(false);
  const [fullscreen, setFullscreen] = React.useState(false);
  const failures = React.useRef(0);
  const viewOnly = !canAnalyze || viewOnlyPref;
  const viewOnlyRef = React.useRef(viewOnly);

  // Connect (again) whenever the session is live or a reconnect was requested.
  React.useEffect(() => {
    if (!active || !snap.vnc_ws_path || !screenRef.current) {
      setStatus("idle");
      return;
    }
    const token = getStoredToken();
    if (!token) return;
    let cancelled = false;
    let rfb: RfbLike | null = null;
    setStatus("connecting");
    setRetryIn(null);

    (async () => {
      try {
        const mod = await import("@novnc/novnc");
        if (cancelled || !screenRef.current) return;
        const wsUrl = `${API_BASE.replace(/^http/, "ws")}${snap.vnc_ws_path}?token=${encodeURIComponent(token)}`;
        const client = new mod.default(screenRef.current, wsUrl);
        client.scaleViewport = true;
        client.resizeSession = true;
        client.background = "transparent";
        client.viewOnly = viewOnlyRef.current;
        client.addEventListener("connect", () => {
          failures.current = 0;
          setStatus("connected");
        });
        client.addEventListener("desktopname", (e) => {
          const name = (e as CustomEvent<{ name?: string }>).detail?.name;
          if (name) setDesktopName(name);
        });
        client.addEventListener("disconnect", () => {
          rfb = null; // already closed: calling disconnect() again makes noVNC log an error
          if (cancelled) return;
          rfbRef.current = null;
          setStatus("disconnected");
          const wait = RETRY_STEPS_S[Math.min(failures.current, RETRY_STEPS_S.length - 1)];
          failures.current += 1;
          setRetryIn(wait);
        });
        rfb = client;
        rfbRef.current = client;
      } catch {
        if (!cancelled) {
          setStatus("disconnected");
          setRetryIn(null);
        }
      }
    })();

    return () => {
      cancelled = true;
      try {
        rfb?.disconnect();
      } catch {
        // already closed
      }
      rfbRef.current = null;
    };
  }, [active, snap.vnc_ws_path, attempt]);

  // Automatic retry countdown while disconnected.
  React.useEffect(() => {
    if (retryIn === null || !active) return;
    if (retryIn <= 0) {
      setRetryIn(null);
      setAttempt((a) => a + 1);
      return;
    }
    const t = window.setTimeout(() => setRetryIn((s) => (s === null ? null : s - 1)), 1000);
    return () => window.clearTimeout(t);
  }, [retryIn, active]);

  // Read-only accounts are always view-only; analysts can switch input off.
  React.useEffect(() => {
    viewOnlyRef.current = viewOnly;
    if (rfbRef.current) rfbRef.current.viewOnly = viewOnly;
  }, [viewOnly, status]);

  React.useEffect(() => {
    const onChange = () => setFullscreen(document.fullscreenElement === wrapperRef.current);
    document.addEventListener("fullscreenchange", onChange);
    return () => document.removeEventListener("fullscreenchange", onChange);
  }, []);

  function reconnect() {
    failures.current = 0;
    setAttempt((a) => a + 1);
  }

  function toggleFullscreen() {
    if (document.fullscreenElement) void document.exitFullscreen();
    else void wrapperRef.current?.requestFullscreen?.();
  }

  function saveFrame() {
    const client = rfbRef.current;
    if (!client) return;
    client.toBlob((blob) => {
      if (!blob) return;
      const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
      downloadBlob(blob, `kacabox_${run.id.slice(0, 8)}_${stamp}.png`);
      toast.success(S.frameSaved);
    }, "image/png");
  }

  async function captureArtifact() {
    try {
      await apiFetch(`/api/v1/runs/${encodeURIComponent(run.id)}/screenshot`, { method: "POST" });
      toast.success(S.captured);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : strings.errors.generic);
    }
  }

  const connected = status === "connected";
  const statusDot =
    status === "connected" ? (
      <StatusDot status="live" label={S.vncConnected} pulse={false} />
    ) : status === "connecting" ? (
      <StatusDot status="connecting" label={S.vncConnecting} />
    ) : (
      <StatusDot status="idle" label={S.vncDisconnected} />
    );

  return (
    <section
      ref={wrapperRef}
      aria-label={S.desktop}
      className={cn(
        "glass flex min-h-0 flex-col overflow-hidden rounded-xl border border-glass-border",
        fullscreen && "rounded-none border-0 bg-background",
        className,
      )}
    >
      <header className="flex min-h-11 flex-wrap items-center justify-between gap-x-3 gap-y-1 border-b border-glass-border px-3 py-1.5">
        <div className="flex min-w-0 items-center gap-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold">
            <MonitorIcon className="size-4 text-muted-foreground" aria-hidden /> {S.desktop}
          </h2>
          {active && statusDot}
          {active && (
            <span className="hidden truncate font-mono text-xs text-muted-foreground sm:inline">
              {desktopName ?? (run.vnc_port ? `VNC :${run.vnc_port}` : "")}
            </span>
          )}
        </div>

        {active && (
          <div className="flex items-center gap-1">
            <Tooltip>
              <TooltipTrigger asChild>
                <span
                  tabIndex={canAnalyze ? -1 : 0}
                  className="rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring"
                >
                  <Toggle
                    size="sm"
                    pressed={viewOnly}
                    onPressedChange={setViewOnlyPref}
                    disabled={!canAnalyze}
                    aria-label={S.viewOnly}
                    className="h-8 gap-1.5 px-2 text-xs"
                  >
                    <EyeIcon /> <span className="hidden md:inline">{S.viewOnly}</span>
                  </Toggle>
                </span>
              </TooltipTrigger>
              <TooltipContent>{canAnalyze ? S.viewOnlyHint : S.viewOnlyForced}</TooltipContent>
            </Tooltip>
            {canAnalyze && (
              <IconButton
                label={S.ctrlAltDel}
                disabled={!connected || viewOnly}
                onClick={() => rfbRef.current?.sendCtrlAltDel()}
              >
                <KeyboardIcon />
              </IconButton>
            )}
            <IconButton label={S.reconnect} onClick={reconnect}>
              <RefreshCwIcon />
            </IconButton>
            <DropdownMenu>
              <Tooltip>
                <TooltipTrigger asChild>
                  <DropdownMenuTrigger asChild>
                    <Button variant="ghost" size="icon" className="size-8" aria-label={S.screenshot}>
                      <CameraIcon />
                    </Button>
                  </DropdownMenuTrigger>
                </TooltipTrigger>
                <TooltipContent>{S.screenshot}</TooltipContent>
              </Tooltip>
              <DropdownMenuContent align="end">
                <DropdownMenuItem disabled={!connected} onSelect={saveFrame}>
                  <DownloadIcon /> {S.saveFrame}
                </DropdownMenuItem>
                {canAnalyze && (
                  <DropdownMenuItem onSelect={() => void captureArtifact()}>
                    <CameraIcon /> {S.captureArtifact}
                  </DropdownMenuItem>
                )}
              </DropdownMenuContent>
            </DropdownMenu>
            <IconButton label={fullscreen ? S.exitFullscreen : S.fullscreen} onClick={toggleFullscreen}>
              {fullscreen ? <MinimizeIcon /> : <MaximizeIcon />}
            </IconButton>
          </div>
        )}
      </header>

      <div className="relative min-h-0 flex-1 bg-black/55">
        {active ? (
          <>
            <div ref={screenRef} className="absolute inset-0 [&_canvas]:outline-none" data-testid="vnc-screen" />
            {!connected && (
              <Overlay>
                {status === "connecting" || status === "idle" ? (
                  <>
                    <Spinner className="size-5 text-primary" />
                    <p className="text-sm text-muted-foreground">{S.vncConnectingBody}</p>
                  </>
                ) : (
                  <>
                    <MonitorOffIcon className="size-6 text-muted-foreground" aria-hidden />
                    <p className="text-sm font-medium">{S.vncUnavailableTitle}</p>
                    <p className="max-w-sm text-sm text-muted-foreground">
                      {S.vncUnavailableBody} {retryIn !== null && S.vncRetrying(retryIn)}
                    </p>
                    <Button variant="outline" size="sm" className="pointer-events-auto mt-1" onClick={reconnect}>
                      <RefreshCwIcon /> {S.reconnect}
                    </Button>
                  </>
                )}
              </Overlay>
            )}
          </>
        ) : phase === "failed" ? (
          <Overlay>
            <TriangleAlertIcon className="size-6 text-malicious" aria-hidden />
            <p className="text-sm font-medium">{S.failedTitle}</p>
            <p className="max-w-sm text-sm text-muted-foreground">{S.failedBody}</p>
            {onShowDetails && (
              <Button variant="outline" size="sm" className="pointer-events-auto mt-1" onClick={onShowDetails}>
                {S.hostDetails}
              </Button>
            )}
          </Overlay>
        ) : run.video_uri ? (
          <RecordingPlayer runId={run.id} />
        ) : phase === "batch" ? (
          <Overlay>
            <ServerCogIcon className="size-6 text-muted-foreground" aria-hidden />
            <p className="text-sm font-medium">{S.batchDesktopTitle}</p>
            <p className="max-w-sm text-sm text-muted-foreground">{S.batchDesktopBody}</p>
          </Overlay>
        ) : (
          <Overlay>
            <MonitorOffIcon className="size-6 text-muted-foreground" aria-hidden />
            <p className="text-sm font-medium">{S.endedTitle}</p>
            <p className="max-w-sm text-sm text-muted-foreground">
              {S.endedBody} {S.recordingNone}
            </p>
          </Overlay>
        )}
      </div>
    </section>
  );
}

function Overlay({ children }: { children: React.ReactNode }) {
  return (
    <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center gap-2 p-6 text-center">
      {children}
    </div>
  );
}

function IconButton({
  label,
  onClick,
  disabled,
  children,
}: {
  label: string;
  onClick: () => void;
  disabled?: boolean;
  children: React.ReactNode;
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button variant="ghost" size="icon" className="size-8" aria-label={label} disabled={disabled} onClick={onClick}>
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

/** The session MP4 needs the bearer token, so it is fetched as a blob instead of a bare <video src>. */
function RecordingPlayer({ runId }: { runId: string }) {
  const [state, setState] = React.useState<{
    url: string | null;
    blob: Blob | null;
    loading: boolean;
    error: string | null;
  }>({ url: null, blob: null, loading: false, error: null });

  React.useEffect(() => {
    return () => {
      if (state.url) URL.revokeObjectURL(state.url);
    };
  }, [state.url]);

  async function fetchVideo(): Promise<Blob | null> {
    setState((s) => ({ ...s, loading: true, error: null }));
    try {
      const blob = await fetchFile(`/api/v1/runs/${encodeURIComponent(runId)}/artifacts/video`);
      const url = URL.createObjectURL(blob);
      setState({ url, blob, loading: false, error: null });
      return blob;
    } catch (err) {
      setState((s) => ({ ...s, loading: false, error: err instanceof Error ? err.message : strings.errors.generic }));
      return null;
    }
  }

  async function download() {
    const blob = state.blob ?? (await fetchVideo());
    if (blob) downloadBlob(blob, `kacabox_${runId.slice(0, 8)}.mp4`);
  }

  if (state.url) {
    return (
      <div className="absolute inset-0 flex flex-col">
        <video controls autoPlay className="min-h-0 w-full flex-1 bg-black object-contain" src={state.url} />

        <div className="flex justify-end border-t border-glass-border px-3 py-1.5">
          <Button variant="ghost" size="sm" onClick={() => void download()}>
            <DownloadIcon /> {S.recordingDownload}
          </Button>
        </div>
      </div>
    );
  }

  return (
    <Overlay>
      <FilmIcon className="size-6 text-muted-foreground" aria-hidden />
      <p className="text-sm font-medium">{S.recording}</p>
      <p className="max-w-sm text-sm text-muted-foreground">{S.endedBody}</p>
      {state.error && <p className="max-w-sm text-sm text-destructive">{state.error}</p>}
      <div className="pointer-events-auto mt-1 flex flex-wrap justify-center gap-2">
        <Button size="sm" onClick={() => void fetchVideo()} disabled={state.loading}>
          {state.loading ? <Spinner /> : <PlayIcon />} {state.loading ? S.recordingLoading : S.recordingPlay}
        </Button>
        <Button variant="outline" size="sm" onClick={() => void download()} disabled={state.loading}>
          <DownloadIcon /> {S.recordingDownload}
        </Button>
      </div>
    </Overlay>
  );
}
