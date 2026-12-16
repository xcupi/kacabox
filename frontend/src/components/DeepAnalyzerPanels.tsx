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
  // Windows PE, Native Backdoors, Ransomware & Infostealers
  { key: "pe_deep", label: "Windows PE Deep Unpacker & Crypto", badge: "PE", accent: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10" },
  { key: "pe_ransomware_config", label: "PE Ransomware Config & Recovery Inhibition", badge: "RANSOM", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "pe_native_backdoor", label: "Native PE Backdoor, Service-DLL & P2P C2", badge: "RAT", accent: "text-red-300 border-red-500/40 bg-red-500/10" },
  { key: "pe64_cpp_stealer", label: "PE64 C++ Infostealer, Clipper & Anti-Analysis", badge: "C++", accent: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10" },
  { key: "pe_winhttp_stager", label: "WinHTTP Stager & Module-Stomping Loader", badge: "STAGER", accent: "text-sky-300 border-sky-500/40 bg-sky-500/10" },
  { key: "pe_iat_dynamic_api", label: "Dynamic API Table & Import Resolver", badge: "IAT", accent: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10" },
  // .NET & Protectors
  { key: "dotnet_pe", label: ".NET Assembly & Metadata Analyzer", badge: ".NET", accent: "text-indigo-300 border-indigo-500/40 bg-indigo-500/10" },
  { key: "dotnet_reactor", label: ".NET Reactor Stage-2 Unpacker & CIL Decryptor", badge: "REACTOR", accent: "text-indigo-300 border-indigo-500/40 bg-indigo-500/10" },
  { key: "dotnet_stealer_il", label: ".NET IL Stealer, Anti-Analysis & Config Extractor", badge: "CIL", accent: "text-indigo-300 border-indigo-500/40 bg-indigo-500/10" },
  { key: "dotnet_rat_deep", label: ".NET RAT C2 & Persistence Inspector", badge: ".NET RAT", accent: "text-indigo-300 border-indigo-500/40 bg-indigo-500/10" },
  // Linux & macOS Binaries
  { key: "elf_deep", label: "Linux ELF Disassembler & Emulation Analyzer", badge: "ELF", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "elf_ransomware", label: "Linux / ESXi ELF32 & ELF64 Ransomware", badge: "ELF RANSOM", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "elf_memfd_loader", label: "Linux memfd / Fileless ELF Loader", badge: "MEMFD", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "macos_dmg", label: "macOS DMG / HFS+ Disk Image Analyzer", badge: "DMG", accent: "text-teal-300 border-teal-500/40 bg-teal-500/10" },
  { key: "macos_macho", label: "macOS Mach-O Binary & Payload Inspector", badge: "MACH-O", accent: "text-teal-300 border-teal-500/40 bg-teal-500/10" },
  { key: "go_macho", label: "macOS Go Mach-O Implant Analyzer", badge: "GO/MAC", accent: "text-teal-300 border-teal-500/40 bg-teal-500/10" },
  { key: "macos_applescript", label: "Compiled macOS AppleScript (.scpt) Analyzer", badge: "SCPT", accent: "text-teal-300 border-teal-500/40 bg-teal-500/10" },
  { key: "macos_applescript_stealer", label: "macOS AppleScript Infostealer & Keychain Harvester", badge: "OSASCRIPT", accent: "text-teal-300 border-teal-500/40 bg-teal-500/10" },
  // Java, Android, Firmware & WASM
  { key: "java_bytecode", label: "JVM Bytecode, Tomcat Memshell & Maven Forensics", badge: "JVM", accent: "text-orange-300 border-orange-500/40 bg-orange-500/10" },
  { key: "jar_analysis", label: "Java Archive (JAR) Manifest & Entry Inspector", badge: "JAR", accent: "text-orange-300 border-orange-500/40 bg-orange-500/10" },
  { key: "android_apk", label: "Android APK / Manifest & DEX Static Analyzer", badge: "APK", accent: "text-lime-300 border-lime-500/40 bg-lime-500/10" },
  { key: "android_dex_deep", label: "Android DEX Spyware & C2 Config Extractor", badge: "DEX", accent: "text-lime-300 border-lime-500/40 bg-lime-500/10" },
  { key: "android_runtime_elf", label: "Android Native Runtime / JNI ELF Analyzer", badge: "JNI", accent: "text-lime-300 border-lime-500/40 bg-lime-500/10" },
  { key: "allwinner_firmware", label: "Allwinner SoC Firmware Image Analyzer", badge: "FW", accent: "text-purple-300 border-purple-500/40 bg-purple-500/10" },
  { key: "esp32_firmware", label: "ESP32 Firmware & NVS Partition Inspector", badge: "ESP32", accent: "text-purple-300 border-purple-500/40 bg-purple-500/10" },
  { key: "wasm_analysis", label: "WebAssembly (WASM) Module Analyzer", badge: "WASM", accent: "text-blue-300 border-blue-500/40 bg-blue-500/10" },
  { key: "bootsector_analysis", label: "16-bit MBR / Bootkit Static Analyzer", badge: "BOOT", accent: "text-purple-300 border-purple-500/40 bg-purple-500/10" },
  // Email, Documents & Browser Exploits
  { key: "outlook_msg", label: "Outlook (.msg) Phishing & Attachment Extractor", badge: "MSG", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "outlook_ost_pst", label: "Outlook OST / PST Mailbox Forensic Extractor", badge: "PST", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "eml_phishing", label: "RFC-822 Email (.eml) Phishing & Header Analyzer", badge: "EML", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "onenote_analysis", label: "Microsoft OneNote (.one) Embedded Dropper Parser", badge: "ONE", accent: "text-purple-300 border-purple-500/40 bg-purple-500/10" },
  { key: "ole_vba_deep", label: "OLE2 / VBA Macro & Multi-Stage Deobfuscator", badge: "VBA", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "ooxml_deep", label: "Office OpenXML (DOCX/XLSX/PPTX) Deep Inspector", badge: "OOXML", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "xlm_macro_deep", label: "Excel 4.0 (XLM) Macro & BIFF8 Formula Analyzer", badge: "XLM", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "pdf_deep", label: "PDF Actions, Multi-Filter & Shellcode Analyzer", badge: "PDF", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "rtf_exploit", label: "RTF Exploit & Embedded OLE Object Carver", badge: "RTF", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "browser_exploit_html", label: "HTML/JS Browser Exploit & Heap-Spray Analyzer", badge: "EXPLOIT", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "vhdx_ads_ransomware", label: "VHDX Container & NTFS ADS Dropper Analyzer", badge: "VHDX", accent: "text-orange-300 border-orange-500/40 bg-orange-500/10" },
  // Scripts, Shells & Extensions
  { key: "ps_encoded_script", label: "PowerShell Encoded Command & Deobfuscator", badge: "PS1", accent: "text-blue-300 border-blue-500/40 bg-blue-500/10" },
  { key: "ps_aes_dropper", label: "PowerShell AES / GZip Staged Dropper", badge: "PS/AES", accent: "text-blue-300 border-blue-500/40 bg-blue-500/10" },
  { key: "ps_implant", label: "PowerShell Post-Exploitation Implant Profiler", badge: "IMPLANT", accent: "text-blue-300 border-blue-500/40 bg-blue-500/10" },
  { key: "vba_script", label: "VBScript / WSH APT Telemetry & C2 Profiler", badge: "VBS", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
  { key: "hta_script", label: "HTA Dropper & Delimiter Deobfuscator", badge: "HTA", accent: "text-yellow-300 border-yellow-500/40 bg-yellow-500/10" },
  { key: "batch_script", label: "Windows Batch (.bat/.cmd) Obfuscation Analyzer", badge: "BAT", accent: "text-yellow-300 border-yellow-500/40 bg-yellow-500/10" },
  { key: "bash_script", label: "Linux Shell (.sh) Dropper & Persistence Analyzer", badge: "SH", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "javascript_analysis", label: "JavaScript Deobfuscator & IOC Extractor", badge: "JS", accent: "text-yellow-300 border-yellow-500/40 bg-yellow-500/10" },
  { key: "browser_extension", label: "Browser Extension (CRX/ZIP) Stealer Analyzer", badge: "EXT", accent: "text-fuchsia-300 border-fuchsia-500/40 bg-fuchsia-500/10" },
  { key: "python_script_analysis", label: "Python AST Static Deobfuscator", badge: "PY", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "python_stealer", label: "Python Infostealer & Webhook Exfil Analyzer", badge: "PY STEAL", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "python_package_implant", label: "Supply-Chain Python Package Implant Analyzer", badge: "PYPI", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  { key: "python_pth_backdoor", label: "Python Site-Packages (.pth) Persistence Backdoor", badge: "PTH", accent: "text-emerald-300 border-emerald-500/40 bg-emerald-500/10" },
  // Network, Memory, Registry & Triage
  { key: "pcap_analysis", label: "PCAP / PCAPNG C2, HTTP & Payload Carver", badge: "PCAP", accent: "text-sky-300 border-sky-500/40 bg-sky-500/10" },
  { key: "regf_hive_analysis", label: "Windows Registry Hive (REGF / Fileless Payload)", badge: "REGF", accent: "text-orange-300 border-orange-500/40 bg-orange-500/10" },
  { key: "windows_minidump", label: "Windows Minidump (.dmp) Process & IOC Analyzer", badge: "MDMP", accent: "text-violet-300 border-violet-500/40 bg-violet-500/10" },
  { key: "volatility_triage", label: "Memory Forensics & Volatility Triage", badge: "MEM", accent: "text-violet-300 border-violet-500/40 bg-violet-500/10" },
  { key: "disk_triage", label: "Disk / Artifact Triage Archive Analyzer", badge: "TRIAGE", accent: "text-violet-300 border-violet-500/40 bg-violet-500/10" },
  { key: "ransom_note", label: "Ransom Note Extortion & Portal Extractor", badge: "NOTE", accent: "text-rose-300 border-rose-500/40 bg-rose-500/10" },
  { key: "keylog_reconstruction", label: "Keylogger Buffer & Keystroke Reconstructor", badge: "KEYLOG", accent: "text-pink-300 border-pink-500/40 bg-pink-500/10" },
  { key: "polyglot_media", label: "Polyglot Media & Embedded Payload Analyzer", badge: "MEDIA", accent: "text-pink-300 border-pink-500/40 bg-pink-500/10" },
  { key: "deobfuscation", label: "Multi-Layer Static Deobfuscator", badge: "DEOBF", accent: "text-cyan-300 border-cyan-500/40 bg-cyan-500/10" },
  { key: "archive", label: "Archive Unpacker & Zip-Bomb / Zip-Slip Guards", badge: "ZIP", accent: "text-amber-300 border-amber-500/40 bg-amber-500/10" },
];

const IGNORED_TOP_LEVEL_KEYS = new Set([
  "filename",
  "size_bytes",
  "entropy",
  "file_type",
  "mime_type",
  "pe",
  "clamav",
]);

const HIGHLIGHT_KEYS = new Set([
  "family",
  "inferred_family",
  "technique",
  "algorithm",
  "symmetric_algorithms",
  "asymmetric_algorithms",
  "primary_aes_mode",
  "primary_onion_portal",
  "encrypted_extensions",
  "ransom_note_filenames",
  "targeted_directories",
  "targeted_directory_count",
  "contact_emails",
  "hardcoded_symmetric_keys",
  "decrypted_string_count",
  "decrypted_strings",
  "decrypted_responses",
  "credential_staging_files",
  "pid_discovery_programs",
  "c2_urls",
  "c2_domains",
  "c2_endpoints",
  "c2_ips",
  "domains",
  "urls",
  "mutexes",
  "service_name",
  "service_dll",
  "scheduled_tasks",
  "registry_keys",
  "persistence_mechanisms",
  "anti_analysis_conditions",
  "anti_analysis_checks",
  "blacklisted_processes",
  "sandbox_ips",
  "clipper_wallet_regexes",
  "crypto_wallets",
  "crypto_algorithms",
  "decryption_password",
  "decryption_keys",
  "stage1_rc4_key",
  "stage2_rc4_key",
  "encodings_used",
  "targeted_hosts",
  "websocket_ports",
  "autoexec_events",
  "wmi_classes",
  "executed_programs",
  "permissions",
  "host_permissions",
  "entry_count",
  "extracted_child_count",
  "zip_bomb_blocked",
  "path_traversal_entries",
  "section_count",
  "imported_api_count",
  "name",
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
  const knownKeys = new Set(ANALYZER_DEFS.map((d) => d.key));
  const activeKnownCards = ANALYZER_DEFS.filter((def) => {
    const val = staticMetadata[def.key];
    return val && typeof val === "object" && !Array.isArray(val) && Object.keys(val as Record<string, unknown>).length > 0;
  });
  const dynamicCards: AnalyzerCardDef[] = Object.entries(staticMetadata)
    .filter(
      ([k, v]) =>
        !knownKeys.has(k) &&
        !IGNORED_TOP_LEVEL_KEYS.has(k) &&
        v &&
        typeof v === "object" &&
        !Array.isArray(v) &&
        Object.keys(v as Record<string, unknown>).length > 0
    )
    .map(([k]) => ({
      key: k,
      label: k
        .split("_")
        .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
        .join(" "),
      badge: "DEEP",
      accent: "text-slate-200 border-slate-600/50 bg-slate-700/20",
    }));

  const activeCards = [...activeKnownCards, ...dynamicCards];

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
                  <span className={`px-2 py-0.5 rounded-sm border text-[10px] font-bold uppercase shrink-0 ${def.accent}`}>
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
