"use client";

import { ChangeEvent, DragEvent, FormEvent, useEffect, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { apiFetch, getStoredToken, SampleSummary, verdictBadgeClass } from "@/lib/api";
import { useSession } from "@/lib/session";
import { strings } from "@/content/strings";

interface HealthStats {
  network_mode: string;
  cape_enabled: boolean;
  integrations: { opencti: boolean; misp: boolean; elk: boolean };
  stats: { total_samples: number; malicious_samples: number; queued_detonations: number };
}

export default function DashboardPage() {
  const router = useRouter();
  const { canAnalyze } = useSession();
  const [samples, setSamples] = useState<SampleSummary[]>([]);
  const [health, setHealth] = useState<HealthStats | null>(null);
  const [query, setQuery] = useState("");
  const [verdictFilter, setVerdictFilter] = useState<string>("");
  const [uploading, setUploading] = useState(false);
  const [dragActive, setDragActive] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function loadData(searchTerm = query, verdict = verdictFilter) {
    try {
      const h = await apiFetch<HealthStats>("/health");
      setHealth(h);
    } catch {
      // Ignore unauthenticated health fallback
    }
    if (!getStoredToken()) return;
    try {
      const params = new URLSearchParams();
      if (searchTerm.trim()) params.set("q", searchTerm.trim());
      if (verdict) params.set("verdict", verdict);
      const data = await apiFetch<SampleSummary[]>(`/api/v1/search?${params.toString()}`);
      setSamples(data);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal memuat sampel (silakan login terlebih dahulu)");
    }
  }

  useEffect(() => {
    loadData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function uploadSingleFile(file: File) {
    setUploading(true);
    setStatusMsg(null);
    setError(null);
    try {
      const formData = new FormData();
      formData.append("file", file);
      const res = await apiFetch<{ sha256: string; verdict: string; threat_score: number; deduplicated: boolean }>(
        "/api/v1/submissions/file",
        { method: "POST", body: formData }
      );
      setStatusMsg(
        `QuickScan selesai (${res.verdict.toUpperCase()} ${res.threat_score}/100)${res.deduplicated ? " [Deduplicated]" : ""}`
      );
      router.push(`/sample/${res.sha256}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload gagal");
    } finally {
      setUploading(false);
    }
  }

  async function handleFileUpload(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    await uploadSingleFile(file);
  }

  function handleDragOver(e: DragEvent<HTMLLabelElement>) {
    e.preventDefault();
    setDragActive(true);
  }

  function handleDragLeave(e: DragEvent<HTMLLabelElement>) {
    e.preventDefault();
    setDragActive(false);
  }

  async function handleDrop(e: DragEvent<HTMLLabelElement>) {
    e.preventDefault();
    setDragActive(false);
    const file = e.dataTransfer.files?.[0];
    if (file && !uploading) {
      await uploadSingleFile(file);
    }
  }

  function onSearchSubmit(e: FormEvent) {
    e.preventDefault();
    loadData(query, verdictFilter);
  }

  return (
    <div className="space-y-6">
      {/* Top Status & QuickScan Upload */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div id="submit" className="lg:col-span-2 scroll-mt-20 rounded-xl border border-slate-800 bg-[#11192e] p-5">
          <div className="flex items-center justify-between">
            <div>
              <h1 className="text-lg font-semibold text-white">Stage 1 QuickScan — Instant Sample Triage</h1>
              <p className="text-xs text-slate-400 mt-0.5">
                Upload file (maks. 250 MB) untuk static analysis, YARA, IOC extraction, &amp; enrichment OpenCTI/MISP (&lt; 10 detik).
              </p>
            </div>
            {health && (
              <span className="text-[11px] px-2.5 py-1 rounded-full bg-slate-800 border border-slate-700 text-cyan-300">
                Net: {health.network_mode}
              </span>
            )}
          </div>

          {canAnalyze ? (
            <label
              onDragOver={handleDragOver}
              onDragLeave={handleDragLeave}
              onDrop={handleDrop}
              className={`mt-4 flex flex-col items-center justify-center rounded-lg border-2 border-dashed p-6 cursor-pointer transition ${
                dragActive
                  ? "border-cyan-400 bg-cyan-500/10"
                  : "border-slate-700 hover:border-cyan-400/70 bg-slate-900/60"
              }`}
            >
              <span className="text-sm font-medium text-cyan-300">
                {uploading ? "Menjalankan Stage 1 QuickScan..." : "Seret & lepas atau klik untuk pilih sampel / arsip ZIP"}
              </span>
              <span className="text-xs text-slate-400 mt-1 text-center">
                Mendukung 28 modul analyzer: PE, .NET, ELF, PDF, Office/XLM, PCAP/PCAPNG, APK/TPK, Regf Hive, Script, Media &amp; ZIP
              </span>
              <input id="sample-file-upload" name="sample_file" type="file" aria-label="Upload sample file" onChange={handleFileUpload} disabled={uploading} className="hidden" />
            </label>
          ) : (
            <p className="mt-4 rounded-lg border border-slate-700 bg-slate-900/60 p-4 text-xs text-slate-400">
              {strings.session.readOnlyNotice}
            </p>
          )}

          {statusMsg && <p className="mt-3 text-xs text-emerald-300">{statusMsg}</p>}
          {error && (
            <p className="mt-3 text-xs text-rose-300">
              {error}{" "}
              <Link href="/login" className="underline text-cyan-300">
                Login di sini
              </Link>
            </p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-200">SOC Telemetry &amp; Connectors</h2>
            <div className="grid grid-cols-3 gap-2 mt-3 text-center">
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5">
                <div className="text-lg font-bold text-white">{health?.stats.total_samples ?? "-"}</div>
                <div className="text-[11px] text-slate-400">Samples</div>
              </div>
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5">
                <div className="text-lg font-bold text-rose-400">{health?.stats.malicious_samples ?? "-"}</div>
                <div className="text-[11px] text-slate-400">Malicious</div>
              </div>
              <div className="rounded-lg bg-slate-900/80 border border-slate-800 p-2.5">
                <div className="text-lg font-bold text-cyan-400">{health?.stats.queued_detonations ?? "-"}</div>
                <div className="text-[11px] text-slate-400">Queued VM</div>
              </div>
            </div>
          </div>

          <div className="mt-4 flex flex-wrap gap-2 text-[11px]">
            {(["opencti", "misp", "elk"] as const).map((k) => {
              const on = health?.integrations[k];
              return (
                <span
                  key={k}
                  className={`px-2 py-0.5 rounded border ${
                    on
                      ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                      : "bg-slate-800 text-slate-400 border-slate-700"
                  }`}
                >
                  {k.toUpperCase()}: {on ? "Connected" : "Preview Mode"}
                </span>
              );
            })}
            <span
              className={`px-2 py-0.5 rounded border ${
                health?.cape_enabled
                  ? "bg-emerald-500/15 text-emerald-300 border-emerald-500/40"
                  : "bg-amber-500/15 text-amber-300 border-amber-500/40"
              }`}
            >
              CAPEv2: {health?.cape_enabled ? "Active" : "Fase 2"}
            </span>
          </div>
        </div>
      </div>

      {/* Unified Search Bar + Results Table */}
      <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5">
        <form onSubmit={onSearchSubmit} className="flex flex-col sm:flex-row gap-3">
          <input
            id="dashboard-search"
            name="q"
            aria-label="Search samples by hash, filename, domain, IP, family, or YARA rule"
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Cari SHA-256, MD5, filename, domain C2, IP, malware family, atau YARA rule..."
            className="flex-1 rounded-lg border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm text-white placeholder-slate-500 focus:border-cyan-400 focus:outline-hidden"
          />
          <select
            id="dashboard-verdict-filter"
            name="verdict"
            aria-label="Filter samples by verdict"
            value={verdictFilter}
            onChange={(e) => {
              setVerdictFilter(e.target.value);
              loadData(query, e.target.value);
            }}
            className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-200"
          >
            <option value="">All Verdicts</option>
            <option value="malicious">Malicious</option>
            <option value="suspicious">Suspicious</option>
            <option value="clean">Clean</option>
          </select>
          <button
            type="submit"
            className="rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold px-5 py-2 text-sm transition"
          >
            Search
          </button>
        </form>

        <div className="mt-4 overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <th className="py-2.5 pr-4">Verdict / Score</th>
                <th className="py-2.5 pr-4">Sample &amp; SHA-256</th>
                <th className="py-2.5 pr-4">File Type</th>
                <th className="py-2.5 pr-4">Family / Tags</th>
                <th className="py-2.5">Last Analyzed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {samples.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-400 text-xs">
                    Belum ada sampel atau Anda belum login. Upload file di atas untuk memulai QuickScan.
                  </td>
                </tr>
              ) : (
                samples.map((s) => (
                  <tr key={s.sha256} className="hover:bg-slate-800/40 transition">
                    <td className="py-3 pr-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full border text-xs font-semibold uppercase ${verdictBadgeClass(
                          s.verdict
                        )}`}
                      >
                        {s.verdict} · {s.threat_score}/100
                      </span>
                    </td>
                    <td className="py-3 pr-4">
                      <Link href={`/sample/${s.sha256}`} className="font-medium text-cyan-300 hover:underline">
                        {s.filename}
                      </Link>
                      <div className="font-mono text-[11px] text-slate-400 truncate max-w-xs">{s.sha256}</div>
                    </td>
                    <td className="py-3 pr-4 text-xs text-slate-300">{s.file_type}</td>
                    <td className="py-3 pr-4">
                      <div className="flex flex-wrap gap-1">
                        {s.malware_family && (
                          <span className="px-2 py-0.5 rounded-sm bg-rose-500/20 text-rose-300 text-[11px] font-medium">
                            {s.malware_family}
                          </span>
                        )}
                        {s.tags.slice(0, 4).map((t) => (
                          <span key={t} className="px-1.5 py-0.5 rounded-sm bg-slate-800 text-slate-300 text-[11px]">
                            {t}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="py-3 text-xs text-slate-400 whitespace-nowrap">
                      {new Date(s.last_analyzed).toLocaleString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
