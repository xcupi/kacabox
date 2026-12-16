"use client";

import { FormEvent, useEffect, useState } from "react";
import { useParams, useRouter } from "next/navigation";
import Link from "next/link";
import { API_BASE, apiFetch, getStoredToken, SampleOverview, verdictBadgeClass } from "@/lib/api";
import { recordRecentSample } from "@/lib/recent";
import { useSession } from "@/lib/session";
import { strings } from "@/content/strings";
import IntelGraphView from "@/components/IntelGraphView";
import DeepAnalyzerPanels from "@/components/DeepAnalyzerPanels";

type TabKey = "detection" | "analyzers" | "activity" | "metadata" | "notes";

export default function SampleOverviewPage() {
  const params = useParams<{ sha256: string }>();
  const router = useRouter();
  const sha256 = params.sha256;

  const [data, setData] = useState<SampleOverview | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>("detection");
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  // Detonation modal state (Hybrid Dual-Mode: Interactive Cockpit OR Batch CAPEv2)
  const [showDetonate, setShowDetonate] = useState(false);
  const { canAnalyze } = useSession();
  const [executionMode, setExecutionMode] = useState<"interactive" | "batch">("interactive");
  const [osProfile, setOsProfile] = useState("win10_x64");
  const [networkMode, setNetworkMode] = useState("inetsim");
  const [durationSec, setDurationSec] = useState(180);
  const [actionScript, setActionScript] = useState("default");
  const [autoConfirmUac, setAutoConfirmUac] = useState(true);
  const [elevatePrivileges, setElevatePrivileges] = useState(false);
  const [changeExtValid, setChangeExtValid] = useState(true);
  const [startDirectory, setStartDirectory] = useState("temp");
  const [osLocale, setOsLocale] = useState("en-US");
  const [enableScriptLogging, setEnableScriptLogging] = useState(true);
  const [enableSslMitm, setEnableSslMitm] = useState(true);
  const [captureMemoryDump, setCaptureMemoryDump] = useState(false);

  // SOC Note form
  const [noteTlp, setNoteTlp] = useState("TLP:AMBER");
  const [noteTicket, setNoteTicket] = useState("");
  const [noteContent, setNoteContent] = useState("");

  async function loadOverview() {
    try {
      const ov = await apiFetch<SampleOverview>(`/api/v1/samples/${sha256}/overview`);
      setData(ov);
      setError(null);
      recordRecentSample({ sha256: ov.sha256, filename: ov.filename, verdict: ov.verdict, score: ov.threat_score });
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat laporan sampel");
    }
  }

  useEffect(() => {
    if (sha256) loadOverview();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sha256]);

  async function submitDetonation(e: FormEvent) {
    e.preventDefault();
    try {
      const run = await apiFetch<{ id: string; execution_mode: string }>(
        `/api/v1/submissions/samples/${sha256}/detonate`,
        {
          method: "POST",
          body: JSON.stringify({
            execution_mode: executionMode,
            os_profile: osProfile,
            network_mode: networkMode,
            duration_sec: durationSec,
            action_script: actionScript,
            auto_confirm_uac: autoConfirmUac,
            elevate_privileges: elevatePrivileges,
            change_extension_to_valid: changeExtValid,
            start_directory: startDirectory,
            os_locale: osLocale,
            record_video_mp4: true,
            enable_script_logging: enableScriptLogging,
            enable_ssl_mitm: enableSslMitm,
            capture_memory_dump: captureMemoryDump,
          }),
        }
      );
      setShowDetonate(false);
      if (run.execution_mode === "interactive") {
        router.push(`/run/${run.id}/cockpit`);
        return;
      }
      setToast("Stage 2 Batch Detonation job berhasil dimasukkan ke antrean CAPEv2.");
      loadOverview();
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Gagal mengirim job detonation");
    }
  }

  async function submitNote(e: FormEvent) {
    e.preventDefault();
    try {
      await apiFetch(`/api/v1/samples/${sha256}/notes`, {
        method: "POST",
        body: JSON.stringify({
          tlp: noteTlp,
          ticket_ref: noteTicket || null,
          content: noteContent,
        }),
      });
      setNoteContent("");
      setNoteTicket("");
      setToast("SOC Note tersimpan.");
      loadOverview();
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Gagal menyimpan catatan");
    }
  }

  async function pushIntegration(target: "opencti" | "misp" | "elk") {
    try {
      const body = target === "elk" ? undefined : JSON.stringify({ tlp: "TLP:AMBER" });
      const res = await apiFetch<Record<string, unknown>>(`/api/v1/samples/${sha256}/push/${target}`, {
        method: "POST",
        body,
      });
      setToast(
        res.pushed
          ? `Berhasil push ke ${target.toUpperCase()}!`
          : `${target.toUpperCase()} dalam preview mode: ${String(res.reason || "OK")}`
      );
    } catch (err) {
      setToast(err instanceof Error ? err.message : `Gagal push ke ${target}`);
    }
  }

  async function downloadStix() {
    try {
      const bundle = await apiFetch<Record<string, unknown>>(`/api/v1/samples/${sha256}/export/stix`);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `kacabox_${sha256.slice(0, 16)}.stix.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setToast("STIX 2.1 bundle berhasil diunduh.");
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Gagal mengunduh STIX 2.1");
    }
  }

  async function downloadQuarantineZip() {
    try {
      const token = getStoredToken();
      const resp = await fetch(`${API_BASE}/api/v1/samples/${sha256}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
      });
      if (!resp.ok) throw new Error(`${resp.status}: Gagal mengunduh arsip karantina`);
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${sha256.slice(0, 16)}_quarantine.zip`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setToast("Arsip karantina (password: infected) berhasil diunduh.");
    } catch (err) {
      setToast(err instanceof Error ? err.message : "Gagal mengunduh sampel");
    }
  }

  if (error) {
    return (
      <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-6 text-sm text-rose-200">
        {error} — <Link href="/" className="underline text-cyan-300">Kembali ke Dashboard</Link>
      </div>
    );
  }
  if (!data) {
    return <div className="text-sm text-slate-400">Memuat Unified Sample Overview...</div>;
  }

  return (
    <div className="space-y-5">
      {toast && (
        <div className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 px-4 py-2.5 text-xs text-cyan-200 flex justify-between">
          <span>{toast}</span>
          <button onClick={() => setToast(null)} className="text-slate-400 hover:text-white">
            ✕
          </button>
        </div>
      )}

      {/* Top Summary Header (Hybrid Analysis 2026 style) */}
      <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 space-y-4">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2.5">
            <span
              className={`px-3 py-1 rounded-full border text-xs font-bold uppercase ${verdictBadgeClass(
                data.verdict
              )}`}
            >
              {data.verdict} · {data.threat_score}/100
            </span>
            {data.malware_family && (
              <span className="px-2.5 py-1 rounded-sm bg-rose-500/20 border border-rose-500/40 text-rose-200 text-xs font-semibold">
                {data.malware_family}
              </span>
            )}
            <h1 className="text-lg font-semibold text-white">{data.filename}</h1>
          </div>
          <div className="font-mono text-xs text-slate-400 break-all">SHA-256: {data.sha256}</div>
          <div className="flex flex-wrap gap-4 text-xs text-slate-400">
            <span>Type: <strong className="text-slate-200">{data.file_type}</strong></span>
            <span>Size: <strong className="text-slate-200">{data.file_size.toLocaleString()} B</strong></span>
            <span>Entropy: <strong className="text-slate-200">{data.entropy}</strong></span>
            <span>
              Indicators:{" "}
              <strong className="text-rose-400">{data.indicator_counts.malicious || 0} Mal</strong> /{" "}
              <strong className="text-amber-300">{data.indicator_counts.suspicious || 0} Sus</strong> /{" "}
              <strong className="text-cyan-300">{data.indicator_counts.informative || 0} Info</strong>
            </span>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800/80">
            {canAnalyze && (
              <>
                <button
                  onClick={() => setShowDetonate(true)}
                  className="rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-3.5 py-2 text-xs transition"
                >
                  Submit to Sandbox (Stage 2)
                </button>
                <button
                  onClick={() => pushIntegration("opencti")}
                  className="rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-slate-200"
                >
                  Push OpenCTI
                </button>
                <button
                  onClick={() => pushIntegration("misp")}
                  className="rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-slate-200"
                >
                  Push MISP
                </button>
                <button
                  onClick={() => pushIntegration("elk")}
                  className="rounded-lg border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-2 text-xs text-slate-200"
                >
                  Push ELK
                </button>
              </>
            )}
            <button
              onClick={() => {
                const md = [
                  `# KacaBox Malware Triage Summary`,
                  `- **Filename**: ${data.filename}`,
                  `- **SHA-256**: \`${data.sha256}\``,
                  `- **Verdict**: ${data.verdict.toUpperCase()} (${data.threat_score}/100)`,
                  `- **Family**: ${data.malware_family || "Unknown"}`,
                  `- **File Type / Entropy**: ${data.file_type} (entropy ${data.entropy})`,
                  `- **MITRE ATT&CK**: ${data.mitre_attack.map((m) => `${m.technique_id} (${m.tactic})`).join(", ") || "None"}`,
                  `- **Indicators**: ${data.indicators.map((i) => `[${i.severity}] ${i.title}`).join("; ") || "None"}`,
                  `- **Domains**: ${(data.extracted_iocs.domains || []).join(", ") || "None"}`,
                  `- **IPs**: ${(data.extracted_iocs.ips || []).join(", ") || "None"}`,
                ].join("\n");
                navigator.clipboard?.writeText(md);
                setToast("Ringkasan Markdown berhasil disalin (Copy for LLM).");
              }}
              className="rounded-lg border border-cyan-500/40 bg-cyan-500/10 hover:bg-cyan-500/20 px-3 py-2 text-xs text-cyan-200"
            >
              Copy for LLM
            </button>
            <button
              type="button"
              onClick={downloadStix}
              className="rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-cyan-300"
            >
              Export STIX 2.1
            </button>
            {canAnalyze && (
              <button
                type="button"
                onClick={downloadQuarantineZip}
                className="rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-amber-300"
              >
                Quarantine ZIP
              </button>
            )}
          </div>
      </div>

      {/* Unified Tabs */}
      <div className="flex flex-wrap gap-2 border-b border-slate-800 pb-2 text-sm" role="tablist">
        {(
          [
            ["detection", "Detection & Intel Graph"],
            ["analyzers", "Deep Analyzers"],
            ["activity", "Activity & MITRE ATT&CK"],
            ["metadata", "Metadata & Strings"],
            ["notes", `SOC Notes (${data.notes.length})`],
          ] as [TabKey, string][]
        ).map(([k, label]) => (
          <button
            key={k}
            role="tab"
            aria-selected={activeTab === k}
            onClick={() => setActiveTab(k)}
            className={`px-4 py-1.5 rounded-lg text-xs font-medium transition ${
              activeTab === k
                ? "bg-cyan-500/20 text-cyan-300 border border-cyan-500/40"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: DETECTION + INTEL GRAPH */}
      {activeTab === "detection" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Categorized Indicators</h2>
            {data.indicators.length === 0 ? (
              <p className="text-xs text-slate-400">Tidak ada indikator mencurigakan pada Stage 1.</p>
            ) : (
              data.indicators.map((ind) => (
                <div key={ind.id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white">{ind.title}</span>
                    <span className={`px-2 py-0.5 rounded-sm border text-[10px] uppercase ${verdictBadgeClass(ind.severity)}`}>
                      {ind.severity} (+{ind.score_weight})
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{ind.description}</p>
                  <div className="mt-1.5 flex gap-2 text-[10px] text-slate-400">
                    <span>Category: {ind.category}</span>
                    <span>Source: {ind.source}</span>
                    {ind.mitre_technique && <span className="text-cyan-300">MITRE: {ind.mitre_technique}</span>}
                  </div>
                </div>
              ))
            )}
          </div>

          <div className="space-y-5">
            {/* Intel Graph Card */}
            <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5">
              <h2 className="text-sm font-semibold text-white mb-2">
                Unified Intel Graph ({data.intel_graph.nodes.length} nodes · {data.intel_graph.edges.length} edges)
              </h2>
              <IntelGraphView nodes={data.intel_graph.nodes} edges={data.intel_graph.edges} />
            </div>

            {/* Sandbox Runs */}
            <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5">
              <h2 className="text-sm font-semibold text-white mb-3">Analysis Runs</h2>
              <div className="space-y-2">
                {data.runs.map((r) => (
                  <div
                    key={r.id}
                    className="flex items-center justify-between rounded-sm border border-slate-800 bg-slate-900/70 px-3 py-2 text-xs"
                  >
                    <div>
                      <span className="uppercase font-semibold text-cyan-300">{r.stage}</span> · {r.os_profile} ·{" "}
                      <span className="text-slate-400">net: {r.network_mode}</span>
                    </div>
                    <div className="flex items-center gap-2">
                      {r.stage === "dynamic" && (
                        <Link
                          href={`/run/${r.id}/cockpit`}
                          className="px-2 py-0.5 rounded-sm bg-cyan-500/20 border border-cyan-500/40 text-cyan-300 text-[10px] hover:bg-cyan-500/30"
                        >
                          Open Cockpit
                        </Link>
                      )}
                      <span className="px-2 py-0.5 rounded-sm bg-slate-800 text-slate-200 uppercase text-[10px]">
                        {r.status}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: DEEP ANALYZERS (WAVES 1–8) */}
      {activeTab === "analyzers" && <DeepAnalyzerPanels staticMetadata={data.static_metadata || {}} />}

      {/* TAB 3: ACTIVITY & MITRE */}
      {activeTab === "activity" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5">
            <h2 className="text-sm font-semibold text-white mb-3">MITRE ATT&amp;CK Mapping</h2>
            {data.mitre_attack.length === 0 ? (
              <p className="text-xs text-slate-400">Belum ada teknik MITRE ATT&amp;CK yang terpetakan.</p>
            ) : (
              <div className="space-y-2">
                {data.mitre_attack.map((m) => (
                  <div key={`${m.tactic}-${m.technique_id}`} className="rounded-sm border border-slate-800 bg-slate-900/70 p-3">
                    <div className="flex justify-between text-xs">
                      <span className="font-semibold text-cyan-300">{m.technique_id}</span>
                      <span className="text-slate-400">{m.tactic}</span>
                    </div>
                    <div className="text-xs text-slate-300 mt-1">{m.indicators.join(", ")}</div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 space-y-4">
            <h2 className="text-sm font-semibold text-white">Extracted Network &amp; System IOCs</h2>
            <div>
              <h3 className="text-xs text-slate-400 uppercase mb-1">Domains ({data.extracted_iocs.domains?.length || 0})</h3>
              <div className="flex flex-wrap gap-1.5">
                {(data.extracted_iocs.domains || []).map((d) => (
                  <span key={d} className="font-mono text-xs px-2 py-0.5 rounded-sm bg-slate-900 border border-slate-700 text-amber-300">
                    {d}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <h3 className="text-xs text-slate-400 uppercase mb-1">IP Addresses ({data.extracted_iocs.ips?.length || 0})</h3>
              <div className="flex flex-wrap gap-1.5">
                {(data.extracted_iocs.ips || []).map((ip) => (
                  <span key={ip} className="font-mono text-xs px-2 py-0.5 rounded-sm bg-slate-900 border border-slate-700 text-rose-300">
                    {ip}
                  </span>
                ))}
              </div>
            </div>
            <div>
              <h3 className="text-xs text-slate-400 uppercase mb-1">URLs ({data.extracted_iocs.urls?.length || 0})</h3>
              <ul className="space-y-1 font-mono text-xs text-slate-300">
                {(data.extracted_iocs.urls || []).map((u) => (
                  <li key={u} className="truncate">{u}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: METADATA */}
      {activeTab === "metadata" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5">
            <h2 className="text-sm font-semibold text-white mb-2">Hashes &amp; Static Structure</h2>
            <pre className="text-xs font-mono bg-slate-950/80 border border-slate-800 rounded-lg p-3 overflow-x-auto max-h-96 text-slate-300">
              {JSON.stringify(
                { sha256: data.sha256, sha1: data.sha1, md5: data.md5, imphash: data.imphash, ...data.static_metadata },
                null,
                2
              )}
            </pre>
          </div>
          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5">
            <h2 className="text-sm font-semibold text-white mb-2">Interesting Strings</h2>
            <pre className="text-xs font-mono bg-slate-950/80 border border-slate-800 rounded-lg p-3 overflow-x-auto max-h-96 text-slate-300">
              {(data.extracted_iocs.interesting_strings || []).join("\n") || "(none)"}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 4: SOC NOTES */}
      {activeTab === "notes" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {canAnalyze ? (
            <form onSubmit={submitNote} className="rounded-xl border border-slate-800 bg-[#11192e] p-5 space-y-3">
              <h2 className="text-sm font-semibold text-white">Tambah Catatan Analis SOC</h2>
              <div className="grid grid-cols-2 gap-3">
                <select
                  id="note-tlp"
                  name="note_tlp"
                  aria-label="TLP classification"
                  value={noteTlp}
                  onChange={(e) => setNoteTlp(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
                >
                  <option value="TLP:CLEAR">TLP:CLEAR</option>
                  <option value="TLP:GREEN">TLP:GREEN</option>
                  <option value="TLP:AMBER">TLP:AMBER</option>
                  <option value="TLP:RED">TLP:RED</option>
                </select>
                <input
                  id="note-ticket"
                  name="note_ticket"
                  aria-label="Incident ticket reference"
                  type="text"
                  value={noteTicket}
                  onChange={(e) => setNoteTicket(e.target.value)}
                  placeholder="Ticket Ref (misal INC-2026-001)"
                  className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-white"
                />
              </div>
              <textarea
                id="note-content"
                name="note_content"
                aria-label="SOC analyst note content"
                required
                rows={4}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Catatan investigasi, hasil korelasi ELK/EDR, atau rekomendasi containment..."
                className="w-full rounded-lg border border-slate-700 bg-slate-900 p-3 text-xs text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-4 py-2 text-xs"
              >
                Simpan Note
              </button>
            </form>
          ) : (
            <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 text-xs text-slate-400">
              {strings.session.readOnlyNotice}
            </div>
          )}

          <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-white">Timeline Catatan SOC</h2>
            {data.notes.length === 0 ? (
              <p className="text-xs text-slate-400">Belum ada catatan analis.</p>
            ) : (
              data.notes.map((n) => (
                <div key={n.id} className="rounded-lg border border-slate-800 bg-slate-900/70 p-3 text-xs">
                  <div className="flex justify-between text-slate-400 mb-1">
                    <span>
                      <strong className="text-slate-200">{n.author_email}</strong> · {n.tlp}
                      {n.ticket_ref ? ` · ${n.ticket_ref}` : ""}
                    </span>
                    <span>{new Date(n.created_at).toLocaleString()}</span>
                  </div>
                  <p className="text-slate-200 whitespace-pre-wrap">{n.content}</p>
                </div>
              ))
            )}
          </div>
        </div>
      )}

      {/* Stage 2 Detonation Modal */}
      {showDetonate && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={submitDetonation}
            className="w-full max-w-lg rounded-xl border border-slate-700 bg-[#11192e] p-6 space-y-4 shadow-2xl"
          >
            <div className="flex justify-between items-center">
              <h2 className="text-base font-semibold text-white">Configure Sandbox Detonation (Stage 2)</h2>
              <button type="button" onClick={() => setShowDetonate(false)} className="text-slate-400 hover:text-white">
                ✕
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs">
              <button
                type="button"
                onClick={() => setExecutionMode("interactive")}
                className={`rounded-lg border p-2.5 text-left transition ${
                  executionMode === "interactive"
                    ? "border-cyan-400 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-700 bg-slate-900 text-slate-400"
                }`}
              >
                <div className="font-semibold">Live Interactive Cockpit</div>
                <div className="text-[10px] opacity-80">noVNC + Live Process Tree &amp; MP4 (ANY.RUN style)</div>
              </button>
              <button
                type="button"
                onClick={() => setExecutionMode("batch")}
                className={`rounded-lg border p-2.5 text-left transition ${
                  executionMode === "batch"
                    ? "border-cyan-400 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-700 bg-slate-900 text-slate-400"
                }`}
              >
                <div className="font-semibold">Automated Batch (CAPEv2)</div>
                <div className="text-[10px] opacity-80">Headless unpacking &amp; full post-mortem report</div>
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label htmlFor="det-os-profile" className="block text-slate-300 mb-1">Target OS Guest</label>
                <select
                  id="det-os-profile"
                  name="os_profile"
                  value={osProfile}
                  onChange={(e) => setOsProfile(e.target.value)}
                  className="w-full rounded-sm border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
                >
                  <option value="win10_x64">Windows 10 64-bit (Enterprise Eval)</option>
                  <option value="win11_x64">Windows 11 64-bit (Enterprise Eval)</option>
                  <option value="ubuntu24_x64">Ubuntu 24.04 64-bit</option>
                </select>
              </div>
              <div>
                <label htmlFor="det-network-mode" className="block text-slate-300 mb-1">Network Mode (Single NIC)</label>
                <select
                  id="det-network-mode"
                  name="network_mode"
                  value={networkMode}
                  onChange={(e) => setNetworkMode(e.target.value)}
                  className="w-full rounded-sm border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
                >
                  <option value="inetsim">Simulated Network (INetSim)</option>
                  <option value="tor">Route via TOR</option>
                  <option value="wireguard_vpn">Controlled Internet (WireGuard Kill-Switch)</option>
                </select>
              </div>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label htmlFor="det-start-dir" className="block text-slate-300 mb-1">Start Object From</label>
                <select
                  id="det-start-dir"
                  name="start_directory"
                  value={startDirectory}
                  onChange={(e) => setStartDirectory(e.target.value)}
                  className="w-full rounded-sm border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
                >
                  <option value="temp">Temp Directory (%TEMP%)</option>
                  <option value="desktop">Desktop</option>
                  <option value="appdata">AppData (%APPDATA%)</option>
                </select>
              </div>
              <div>
                <label htmlFor="det-os-locale" className="block text-slate-300 mb-1">OS Locale</label>
                <select
                  id="det-os-locale"
                  name="os_locale"
                  value={osLocale}
                  onChange={(e) => setOsLocale(e.target.value)}
                  className="w-full rounded-sm border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
                >
                  <option value="en-US">United States (en-US)</option>
                  <option value="id-ID">Indonesia (id-ID)</option>
                  <option value="ru-RU">Russia (ru-RU)</option>
                  <option value="zh-CN">China (zh-CN)</option>
                  <option value="ja-JP">Japan (ja-JP)</option>
                  <option value="de-DE">Germany (de-DE)</option>
                </select>
              </div>
            </div>

            <div className="text-xs">
              <label htmlFor="det-duration" className="block text-slate-300 mb-1">Runtime Duration: {durationSec} detik</label>
              <input
                id="det-duration"
                name="duration_sec"
                type="range"
                min={30}
                max={360}
                step={30}
                value={durationSec}
                onChange={(e) => setDurationSec(Number(e.target.value))}
                className="w-full accent-cyan-400"
              />
            </div>

            <div className="text-xs">
              <label htmlFor="det-action-script" className="block text-slate-300 mb-1">Runtime Action / Anti-Evasion Script</label>
              <select
                id="det-action-script"
                name="action_script"
                value={actionScript}
                onChange={(e) => setActionScript(e.target.value)}
                className="w-full rounded-sm border border-slate-700 bg-slate-900 px-2.5 py-2 text-white"
              >
                <option value="default">Default Analysis</option>
                <option value="heavy_anti_evasion">Heavy Anti-Evasion</option>
                <option value="random_desktop_files">Random Desktop Files</option>
                <option value="simulate_human">Simulate Human Interaction</option>
              </select>
            </div>

            <div className="grid grid-cols-2 gap-2 text-xs text-slate-300">
              <label htmlFor="det-uac" className="flex items-center gap-2">
                <input id="det-uac" name="auto_confirm_uac" type="checkbox" checked={autoConfirmUac} onChange={(e) => setAutoConfirmUac(e.target.checked)} />
                Auto-confirm UAC
              </label>
              <label htmlFor="det-elevate" className="flex items-center gap-2">
                <input id="det-elevate" name="elevate_privileges" type="checkbox" checked={elevatePrivileges} onChange={(e) => setElevatePrivileges(e.target.checked)} />
                Elevate privileges
              </label>
              <label htmlFor="det-ext" className="flex items-center gap-2">
                <input id="det-ext" name="change_extension_to_valid" type="checkbox" checked={changeExtValid} onChange={(e) => setChangeExtValid(e.target.checked)} />
                Fix extension via magic
              </label>
              <label htmlFor="det-script-log" className="flex items-center gap-2">
                <input
                  id="det-script-log"
                  name="enable_script_logging"
                  type="checkbox"
                  checked={enableScriptLogging}
                  onChange={(e) => setEnableScriptLogging(e.target.checked)}
                />
                AMSI / Script Logging
              </label>
              <label htmlFor="det-ssl" className="flex items-center gap-2">
                <input id="det-ssl" name="enable_ssl_mitm" type="checkbox" checked={enableSslMitm} onChange={(e) => setEnableSslMitm(e.target.checked)} />
                SSL/TLS MITM Proxy
              </label>
              <label htmlFor="det-memdump" className="flex items-center gap-2">
                <input
                  id="det-memdump"
                  name="capture_memory_dump"
                  type="checkbox"
                  checked={captureMemoryDump}
                  onChange={(e) => setCaptureMemoryDump(e.target.checked)}
                />
                Memory Dump (Vol3)
              </label>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowDetonate(false)}
                className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-4 py-2 text-xs"
              >
                {executionMode === "interactive" ? "Launch Live Cockpit" : "Queue Batch Detonation"}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}
