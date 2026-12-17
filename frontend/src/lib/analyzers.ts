/**
 * Deep analyzer catalogue: static_metadata keys written by the backend
 * analyzers (backend/app/services/analyzers), their display names and groups.
 * Keys not listed here still render, under "Other analyzers".
 */

export interface AnalyzerDef {
  key: string;
  label: string;
  badge: string;
  group: string;
}

const G = {
  pe: "Windows PE",
  dotnet: ".NET",
  unix: "Linux & macOS",
  mobile: "Java, Android, firmware & WASM",
  docs: "Email, documents & browser",
  scripts: "Scripts & extensions",
  forensics: "Network, memory & triage",
  other: "Other analyzers",
} as const;

export const ANALYZER_GROUPS: readonly string[] = Object.values(G);

export const ANALYZER_DEFS: readonly AnalyzerDef[] = [
  { key: "pe_deep", label: "Windows PE deep unpacker & crypto", badge: "PE", group: G.pe },
  { key: "pe_ransomware_config", label: "PE ransomware config & recovery inhibition", badge: "RANSOM", group: G.pe },
  { key: "pe_native_backdoor", label: "Native PE backdoor, service DLL & P2P C2", badge: "RAT", group: G.pe },
  { key: "pe64_cpp_stealer", label: "PE64 C++ infostealer, clipper & anti-analysis", badge: "C++", group: G.pe },
  { key: "pe_winhttp_stager", label: "WinHTTP stager & module-stomping loader", badge: "STAGER", group: G.pe },
  { key: "pe_iat_dynamic_api", label: "Dynamic API table & import resolver", badge: "IAT", group: G.pe },
  { key: "dotnet_pe", label: ".NET assembly & metadata", badge: ".NET", group: G.dotnet },
  { key: "dotnet_reactor", label: ".NET Reactor stage-2 unpacker & CIL decryptor", badge: "REACTOR", group: G.dotnet },
  {
    key: "dotnet_stealer_il",
    label: ".NET IL stealer, anti-analysis & config extractor",
    badge: "CIL",
    group: G.dotnet,
  },
  { key: "dotnet_rat_deep", label: ".NET RAT C2 & persistence", badge: ".NET RAT", group: G.dotnet },
  { key: "elf_deep", label: "Linux ELF disassembler & emulation", badge: "ELF", group: G.unix },
  { key: "elf_ransomware", label: "Linux / ESXi ELF ransomware", badge: "ELF RANSOM", group: G.unix },
  { key: "elf_memfd_loader", label: "Linux memfd / fileless ELF loader", badge: "MEMFD", group: G.unix },
  { key: "macos_dmg", label: "macOS DMG / HFS+ disk image", badge: "DMG", group: G.unix },
  { key: "macos_macho", label: "macOS Mach-O binary & payload", badge: "MACH-O", group: G.unix },
  { key: "go_macho", label: "macOS Go Mach-O implant", badge: "GO/MAC", group: G.unix },
  { key: "macos_applescript", label: "Compiled macOS AppleScript (.scpt)", badge: "SCPT", group: G.unix },
  {
    key: "macos_applescript_stealer",
    label: "macOS AppleScript infostealer & keychain harvester",
    badge: "OSASCRIPT",
    group: G.unix,
  },
  { key: "java_bytecode", label: "JVM bytecode, Tomcat memshell & Maven forensics", badge: "JVM", group: G.mobile },
  { key: "jar_analysis", label: "Java archive (JAR) manifest & entries", badge: "JAR", group: G.mobile },
  { key: "android_apk", label: "Android APK manifest & DEX", badge: "APK", group: G.mobile },
  { key: "android_dex_deep", label: "Android DEX spyware & C2 config", badge: "DEX", group: G.mobile },
  { key: "android_runtime_elf", label: "Android native runtime / JNI ELF", badge: "JNI", group: G.mobile },
  { key: "allwinner_firmware", label: "Allwinner SoC firmware image", badge: "FW", group: G.mobile },
  { key: "esp32_firmware", label: "ESP32 firmware & NVS partition", badge: "ESP32", group: G.mobile },
  { key: "wasm_analysis", label: "WebAssembly (WASM) module", badge: "WASM", group: G.mobile },
  { key: "bootsector_analysis", label: "16-bit MBR / bootkit", badge: "BOOT", group: G.mobile },
  { key: "outlook_msg", label: "Outlook (.msg) phishing & attachments", badge: "MSG", group: G.docs },
  { key: "outlook_ost_pst", label: "Outlook OST / PST mailbox", badge: "PST", group: G.docs },
  { key: "eml_phishing", label: "RFC 822 email (.eml) phishing & headers", badge: "EML", group: G.docs },
  { key: "onenote_analysis", label: "OneNote (.one) embedded dropper", badge: "ONE", group: G.docs },
  { key: "ole_vba_deep", label: "OLE2 / VBA macro & multi-stage deobfuscator", badge: "VBA", group: G.docs },
  { key: "ooxml_deep", label: "Office Open XML (DOCX/XLSX/PPTX)", badge: "OOXML", group: G.docs },
  { key: "xlm_macro_deep", label: "Excel 4.0 (XLM) macro & BIFF8 formulas", badge: "XLM", group: G.docs },
  { key: "pdf_deep", label: "PDF actions, filters & shellcode", badge: "PDF", group: G.docs },
  { key: "rtf_exploit", label: "RTF exploit & embedded OLE objects", badge: "RTF", group: G.docs },
  { key: "browser_exploit_html", label: "HTML/JS browser exploit & heap spray", badge: "EXPLOIT", group: G.docs },
  { key: "vhdx_ads_ransomware", label: "VHDX container & NTFS ADS dropper", badge: "VHDX", group: G.docs },
  { key: "ps_encoded_script", label: "PowerShell encoded command & deobfuscator", badge: "PS1", group: G.scripts },
  { key: "ps_aes_dropper", label: "PowerShell AES / GZip staged dropper", badge: "PS/AES", group: G.scripts },
  { key: "ps_implant", label: "PowerShell post-exploitation implant", badge: "IMPLANT", group: G.scripts },
  { key: "vba_script", label: "VBScript / WSH telemetry & C2", badge: "VBS", group: G.scripts },
  { key: "hta_script", label: "HTA dropper & delimiter deobfuscator", badge: "HTA", group: G.scripts },
  { key: "batch_script", label: "Windows batch (.bat/.cmd) obfuscation", badge: "BAT", group: G.scripts },
  { key: "bash_script", label: "Linux shell (.sh) dropper & persistence", badge: "SH", group: G.scripts },
  { key: "javascript_analysis", label: "JavaScript deobfuscator & IOC extractor", badge: "JS", group: G.scripts },
  { key: "browser_extension", label: "Browser extension (CRX/ZIP) stealer", badge: "EXT", group: G.scripts },
  { key: "python_script_analysis", label: "Python AST static deobfuscator", badge: "PY", group: G.scripts },
  { key: "python_stealer", label: "Python infostealer & webhook exfiltration", badge: "PY STEAL", group: G.scripts },
  { key: "python_package_implant", label: "Supply-chain Python package implant", badge: "PYPI", group: G.scripts },
  { key: "python_pth_backdoor", label: "Python site-packages (.pth) persistence", badge: "PTH", group: G.scripts },
  { key: "pcap_analysis", label: "PCAP / PCAPNG C2, HTTP & payload carver", badge: "PCAP", group: G.forensics },
  { key: "regf_hive_analysis", label: "Windows registry hive (REGF)", badge: "REGF", group: G.forensics },
  { key: "windows_minidump", label: "Windows minidump (.dmp) processes & IOCs", badge: "MDMP", group: G.forensics },
  { key: "volatility_triage", label: "Memory forensics & Volatility triage", badge: "MEM", group: G.forensics },
  { key: "disk_triage", label: "Disk / artifact triage archive", badge: "TRIAGE", group: G.forensics },
  { key: "ransom_note", label: "Ransom note extortion & portals", badge: "NOTE", group: G.forensics },
  {
    key: "keylog_reconstruction",
    label: "Keylogger buffer & keystroke reconstruction",
    badge: "KEYLOG",
    group: G.forensics,
  },
  { key: "polyglot_media", label: "Polyglot media & embedded payloads", badge: "MEDIA", group: G.forensics },
  { key: "deobfuscation", label: "Multi-layer static deobfuscator", badge: "DEOBF", group: G.forensics },
  { key: "archive", label: "Archive unpacker & zip-bomb / zip-slip guards", badge: "ZIP", group: G.forensics },
];

/** Basic metadata every file has; shown under "All static metadata" instead of as an analyzer card. */
const BASE_KEYS = new Set(["filename", "size_bytes", "entropy", "file_type", "mime_type", "pe", "clamav"]);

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

export interface AnalyzerHighlight {
  key: string;
  value: string;
}

/** Key facts from an analyzer payload (first 10, nested up to 4 levels). */
export function extractHighlights(obj: unknown, prefix = "", depth = 0): AnalyzerHighlight[] {
  const hits: AnalyzerHighlight[] = [];
  if (depth > 4 || obj === null || obj === undefined || typeof obj !== "object" || Array.isArray(obj)) return hits;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    if (v === null || v === undefined || v === "" || (Array.isArray(v) && v.length === 0)) continue;
    const path = prefix ? `${prefix}.${k}` : k;
    if (HIGHLIGHT_KEYS.has(k)) {
      const value = Array.isArray(v) ? v.slice(0, 6).join(", ") : typeof v === "object" ? JSON.stringify(v) : String(v);
      if (value.trim()) hits.push({ key: path, value: value.slice(0, 220) });
    } else if (typeof v === "object") {
      hits.push(...extractHighlights(v, path, depth + 1));
    }
  }
  return hits.slice(0, 10);
}

function title(key: string): string {
  return key
    .split("_")
    .map((w) => w.charAt(0).toUpperCase() + w.slice(1))
    .join(" ");
}

export interface ActiveAnalyzer extends AnalyzerDef {
  payload: Record<string, unknown>;
}

/** Analyzers that produced a non-empty object for this sample, catalogue order first. */
export function activeAnalyzers(staticMetadata: Record<string, unknown>): ActiveAnalyzer[] {
  const isFilled = (v: unknown): v is Record<string, unknown> =>
    Boolean(v) && typeof v === "object" && !Array.isArray(v) && Object.keys(v as object).length > 0;
  const known = new Set(ANALYZER_DEFS.map((d) => d.key));
  const listed = ANALYZER_DEFS.filter((d) => isFilled(staticMetadata[d.key])).map((d) => ({
    ...d,
    payload: staticMetadata[d.key] as Record<string, unknown>,
  }));
  const extra = Object.entries(staticMetadata)
    .filter(([k, v]) => !known.has(k) && !BASE_KEYS.has(k) && isFilled(v))
    .map(([k, v]) => ({
      key: k,
      label: title(k),
      badge: "DEEP",
      group: G.other,
      payload: v as Record<string, unknown>,
    }));
  return [...listed, ...extra];
}
