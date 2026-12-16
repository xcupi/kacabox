"use client";

import { useEffect, useRef, useState } from "react";
import { API_BASE, getStoredToken } from "@/lib/api";

interface VncViewerProps {
  vncWsPath?: string | null;
  vncPort?: number | null;
  executionMode: string;
  videoUrl?: string | null;
  onCaptureScreenshot?: () => void;
}

export default function VncViewer({
  vncWsPath,
  vncPort,
  executionMode,
  videoUrl,
  onCaptureScreenshot,
}: VncViewerProps) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const rfbRef = useRef<{ sendCtrlAltDel: () => void; disconnect: () => void } | null>(null);
  const [status, setStatus] = useState<"idle" | "connecting" | "connected" | "disconnected">("idle");
  const [disconnectNote, setDisconnectNote] = useState<string | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    if (!vncWsPath || executionMode !== "interactive" || !containerRef.current) {
      return;
    }
    const token = getStoredToken();
    if (!token) {
      setStatus("disconnected");
      setDisconnectNote("Token autentikasi belum tersedia.");
      return;
    }

    let cancelled = false;
    setStatus("connecting");
    setDisconnectNote(null);

    (async () => {
      try {
        const mod = await import("@novnc/novnc");
        if (cancelled || !containerRef.current) return;
        const RFB = mod.default;
        const wsBase = API_BASE.replace(/^http/, "ws");
        const wsUrl = `${wsBase}${vncWsPath}?token=${encodeURIComponent(token)}`;
        const rfb = new RFB(containerRef.current, wsUrl);
        rfb.scaleViewport = true;
        rfb.resizeSession = true;
        rfb.addEventListener("connect", () => {
          setStatus("connected");
          setDisconnectNote(null);
        });
        rfb.addEventListener("disconnect", (ev: Event) => {
          const detail = (ev as CustomEvent<{ clean?: boolean }>)?.detail;
          setStatus("disconnected");
          setDisconnectNote(
            detail?.clean
              ? "Sesi VNC ditutup dengan bersih."
              : "Koneksi ke QEMU VNC proxy terputus atau guest VM belum listen di port VNC."
          );
        });
        rfbRef.current = rfb;
      } catch (err) {
        setStatus("disconnected");
        setDisconnectNote(err instanceof Error ? err.message : "Gagal menginisialisasi klien noVNC.");
      }
    })();

    return () => {
      cancelled = true;
      try {
        rfbRef.current?.disconnect();
      } catch {
        // ignore cleanup disconnect error
      }
      rfbRef.current = null;
    };
  }, [vncWsPath, executionMode, attempt]);

  return (
    <div className="rounded-xl border border-slate-800 bg-[#070b14] overflow-hidden">
      <div className="bg-[#11192e] border-b border-slate-800 px-3 py-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
        <div className="flex items-center gap-2">
          <span>
            Interactive VM Stream (
            {executionMode === "interactive" ? `noVNC · QEMU :${vncPort ?? "pending"}` : "Batch Replay"})
          </span>
          <span
            className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
              status === "connected"
                ? "bg-emerald-500/20 text-emerald-300"
                : status === "connecting"
                ? "bg-amber-500/20 text-amber-300"
                : "bg-slate-800 text-slate-400"
            }`}
          >
            {status}
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          {executionMode === "interactive" && (
            <>
              <button
                type="button"
                onClick={() => rfbRef.current?.sendCtrlAltDel()}
                className="px-2 py-0.5 rounded-sm bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
              >
                Ctrl+Alt+Del
              </button>
              <button
                type="button"
                onClick={() => setAttempt((a) => a + 1)}
                className="px-2 py-0.5 rounded-sm bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700"
              >
                Reconnect VNC
              </button>
            </>
          )}
          {onCaptureScreenshot && (
            <button
              type="button"
              onClick={onCaptureScreenshot}
              className="px-2 py-0.5 rounded-sm bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700"
            >
              Screenshot
            </button>
          )}
        </div>
      </div>

      <div className="relative h-[340px] bg-linear-to-b from-[#0a1020] to-[#060911]">
        {videoUrl && status !== "connected" ? (
          <video controls className="w-full h-full object-contain bg-black" src={videoUrl} />
        ) : (
          <>
            <div ref={containerRef} className="w-full h-full" />
            {status !== "connected" && (
              <div className="absolute inset-0 flex flex-col items-center justify-center p-6 text-center pointer-events-none">
                <div className="rounded-lg border border-slate-700/80 bg-slate-900/85 px-5 py-4 max-w-md space-y-2">
                  <div className="text-sm font-semibold text-cyan-300">
                    KacaBox Interactive Viewport (@novnc/novnc)
                  </div>
                  <p className="text-xs text-slate-400">
                    {status === "connecting"
                      ? "Menghubungkan ke QEMU VNC WebSocket proxy..."
                      : disconnectNote ||
                        "QEMU Guest VM VNC belum aktif pada host lokal ini. Saat dideploy di bare-metal Tier 1, desktop Windows/Ubuntu tampil interaktif penuh di sini."}
                  </p>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
