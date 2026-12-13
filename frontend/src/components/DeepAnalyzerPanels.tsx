"use client";

import React from "react";

interface DeepAnalyzerPanelsProps {
  staticMetadata: Record<string, unknown>;
}

interface AnalyzerCardDef {
  key: string;
  label: string;
  badge: string;
  accent: string;
}

const ANALYZER_DEFS: AnalyzerCardDef[] = [
  { key: "pe_deep", label: "Windows PE Deep Unpacker & Crypto", badge: "PE", accent: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10" },
  { key: "dotnet_pe", label: ".NET Assembly & Metadata Analyzer", badge: ".NET", accent: "text-indigo-300 border-indigo-500/40 bg-indigo-500/10" },
  { key: "elf_deep", label: "Linux ELF Disassembler & Unicorn Emulator", badge: "ELF", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "ole_vba_deep", label: "OLE2 / VBA Macro & UserForm Deobfuscator", badge: "VBA", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "xlm_macro_deep", label: "Excel 4.0 (XLM) Macro & BIFF8 Analyzer", badge: "XLM", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "pdf_deep", label: "PDF Multi-Filter & Shellcode Emulator", badge: "PDF", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "rtf_exploit", label: "RTF Exploit & Embedded Object Carver", badge: "RTF", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "pcap_analysis", label: "PCAP / PCAPNG Covert Channel & RAT Decryptor", badge: "PCAP", accent: "text-sky-300 border-sky-500/40 bg-sky-500/10" },
  { key: "browser_extension", label: "Browser Extension & JS Stealer Analyzer", badge: "EXT", accent: "text-fuchsia-300 border-fuchsia-500/40 bg-fuchsia-500/10" },
  { key: "javascript_analysis", label: "JavaScript Deobfuscator & IOC Extractor", badge: "JS", accent: "text-yellow-300 border-yellow-500/40 bg-yellow-500/10" },
  { key: "android_apk", label: "Android APK / DEX Static Analyzer", badge: "APK", accent: "text-lime-300 border-lime-500/40 bg-lime-500/10" },
  { key: "flarebear_apk", label: "Android DEX Crypto & Asset Solver", badge: "APK+", accent: "text-lime-300 border-lime-500/40 bg-lime-500/10" },
  { key: "tizen_tpk", label: "Tizen TPK Package & EXIF/AES Analyzer", badge: "TPK", accent: "text-teal-300 border-teal-500/40 bg-teal-500/10" },
  { key: "regf_hive_analysis", label: "Windows Registry Hive (REGF / Gozi-ISFB V3)", badge: "REGF", accent: "text-orange-300 border-orange-500/40 bg-orange-500/10" },
  { key: "disk_triage", label: "Disk / Memory Triage Archive Analyzer", badge: "TRIAGE", accent: "text-violet-300 border-violet-500/40 bg-violet-500/10" },
  { key: "bmphide_analysis", label: "BMPHIDE Nested LSB Steganography Extractor", badge: "STEGO", accent: "text-pink-300 border-pink-500/40 bg-pink-500/10" },
  { key: "polyglot_media", label: "Polyglot Media & OCR Payload Analyzer", badge: "MEDIA", accent: "text-pink-300 border-pink-500/40 bg-pink-500/10" },
  { key: "ines_rom_analysis", label: "iNES 6502 ROM & CHR Tile Decoder", badge: "ROM", accent: "text-purple-300 border-purple-500/40 bg-purple-500/10" },
  { key: "mugatu_gif_analysis", label: "XTEA Encrypted GIF Ransomware Decryptor", badge: "XTEA", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "wasm_analysis", label: "WebAssembly (WASM) Module Analyzer", badge: "WASM", accent: "text-blue-300 border-blue-500/40 bg-blue-500/10" },
  { key: "python_script_analysis", label: "Python AST Static Decoder", badge: "PY", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "deobfuscation", label: "Esoteric / Multi-Layer Deobfuscator", badge: "DEOBF", accent: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10" },
  { key: "archive", label: "Archive Unpacker & Zip-Bomb / Zip-Slip Guards", badge: "ZIP", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
];

const HIGHLIGHT_KEYS = new Set([
  "recovered_flag",
  "recovered_secret",
  "recovered_password",
  "technique",
  "algorithm",
  "inferred_family",
  "decryption_password",
  "exfil_serpent_key",
  "stage1_rc4_key",
  "stage2_rc4_key",
  "c2_urls",
  "c2_domains",
  "ocr_raw",
  "entry_count",
  "extracted_child_count",
  "zip_bomb_blocked",
  "path_traversal_entries",
  "name",
  "permissions",
  "host_permissions",
  "domains",
  "urls",
  "encodings_used",
  "crypto_algorithms",
  "anti_analysis_conditions",
  "targeted_hosts",
  "websocket_ports",
  "crypto_wallets",
  "decrypted_strings",
  "autoexec_events",
  "wmi_classes",
  "executed_programs",
  "decryption_keys",
  "section_count",
  "imported_api_count",
]);

function extractHighlights(obj: unknown, prefix = "", depth = 0): Array<{ key: string; value: string }> {
  const hits: Array<{ key: string; value: string }> = [];
  if (depth > 4 || obj === null || obj === undefined) return hits;
  if (typeof obj === "object" && !Array.isArray(obj)) {
    for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
      if (v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0)) continue;
      if (HIGHLIGHT_KEYS.has(k)) {
        const strVal = Array.isArray(v) ? v.slice(0, 6).join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v);
        if (strVal.trim()) {
          hits.push({ key: prefix ? `${prefix}.${k}` : k, value: strVal.slice(0, 220) });
        }
      } else if (typeof v === "object") {
        hits.push(...extractHighlights(v, prefix ? `${prefix}.${k}` : k, depth + 1));
      }
    }
  }
  return hits.slice(0, 10);
}

export default function DeepAnalyzerPanels({ staticMetadata }: DeepAnalyzerPanelsProps) {
  const activeCards = ANALYZER_DEFS.filter((def) => {
    const val = staticMetadata[def.key];
    return val && typeof val === "object" && Object.keys(val as Record<string, unknown>).length > 0;
  });

  if (activeCards.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-[#11192e] p-5 text-xs text-slate-400">
        Tidak ada modul deep analyzer khusus yang terpicu untuk sampel ini. Lihat tab{" "}
        <strong className="text-slate-200">Metadata &amp; Strings</strong> untuk detail statis dasar.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {activeCards.map((def) => {
          const payload = staticMetadata[def.key];
          const highlights = extractHighlights(payload);
          return (
            <div key={def.key} className="rounded-xl border border-slate-800 bg-[#11192e] p-4 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className={`px-2 py-0.5 rounded border text-[10px] font-bold uppercase shrink-0 ${def.accent}`}>
                    {def.badge}
                  </span>
                  <h3 className="text-xs font-semibold text-white truncate">{def.label}</h3>
                </div>
                <span className="font-mono text-[10px] text-slate-500 shrink-0">{def.key}</span>
              </div>

              {highlights.length > 0 && (
                <div className="space-y-1.5">
                  {highlights.map((h) => (
                    <div
                      key={`${def.key}-${h.key}`}
                      className="rounded-lg border border-slate-800 bg-slate-950/70 px-2.5 py-1.5 text-xs flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1"
                    >
                      <span className="text-[11px] text-slate-400 font-mono shrink-0">{h.key}</span>
                      <span className="font-mono text-[11px] text-cyan-200 break-all sm:text-right">{h.value}</span>
                    </div>
                  ))}
                </div>
              )}

              <details className="group">
                <summary className="cursor-pointer text-[11px] text-slate-400 hover:text-cyan-300 select-none">
                  Inspect raw analyzer JSON
                </summary>
                <pre className="mt-2 text-[11px] font-mono bg-slate-950/90 border border-slate-800 rounded-lg p-3 overflow-x-auto max-h-72 text-slate-300">
                  {JSON.stringify(payload, null, 2)}
                </pre>
              </details>
            </div>
          );
        })}
      </div>
    </div>
  );
}
