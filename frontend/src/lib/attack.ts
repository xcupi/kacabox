/**
 * MITRE ATT&CK reference data for the techniques KacaBox analyzers can emit.
 * Names follow ATT&CK Enterprise (T14xx IDs are ATT&CK for Mobile).
 * Unknown IDs still render; they just show the ID without a name.
 */

export interface AttackTactic {
  id: string;
  name: string;
}

/** Enterprise tactics in kill-chain order. */
export const ATTACK_TACTICS: readonly AttackTactic[] = [
  { id: "TA0043", name: "Reconnaissance" },
  { id: "TA0042", name: "Resource Development" },
  { id: "TA0001", name: "Initial Access" },
  { id: "TA0002", name: "Execution" },
  { id: "TA0003", name: "Persistence" },
  { id: "TA0004", name: "Privilege Escalation" },
  { id: "TA0005", name: "Defense Evasion" },
  { id: "TA0006", name: "Credential Access" },
  { id: "TA0007", name: "Discovery" },
  { id: "TA0008", name: "Lateral Movement" },
  { id: "TA0009", name: "Collection" },
  { id: "TA0011", name: "Command and Control" },
  { id: "TA0010", name: "Exfiltration" },
  { id: "TA0040", name: "Impact" },
];

const TACTIC_KEY = (name: string) => name.toLowerCase().replace(/[^a-z]/g, "");

const TACTIC_BY_KEY = new Map(ATTACK_TACTICS.map((t) => [TACTIC_KEY(t.name), t]));

/** Matches "Defense Evasion", "defense-evasion", "defense_evasion". */
export function findTactic(name: string): AttackTactic | null {
  return TACTIC_BY_KEY.get(TACTIC_KEY(name)) ?? null;
}

export function tacticOrder(name: string): number {
  const tactic = findTactic(name);
  return tactic ? ATTACK_TACTICS.indexOf(tactic) : ATTACK_TACTICS.length;
}

const TECHNIQUE_NAMES: Record<string, string> = {
  T1005: "Data from Local System",
  T1014: "Rootkit",
  T1016: "System Network Configuration Discovery",
  "T1016.001": "Internet Connection Discovery",
  T1027: "Obfuscated Files or Information",
  "T1027.001": "Binary Padding",
  "T1027.002": "Software Packing",
  "T1027.003": "Steganography",
  "T1027.007": "Dynamic API Resolution",
  "T1027.009": "Embedded Payloads",
  T1036: "Masquerading",
  "T1036.004": "Masquerade Task or Service",
  "T1036.007": "Double File Extension",
  T1041: "Exfiltration Over C2 Channel",
  T1047: "Windows Management Instrumentation",
  T1048: "Exfiltration Over Alternative Protocol",
  "T1048.003": "Exfiltration Over Unencrypted Non-C2 Protocol",
  T1053: "Scheduled Task/Job",
  "T1053.005": "Scheduled Task",
  T1055: "Process Injection",
  "T1055.012": "Process Hollowing",
  T1056: "Input Capture",
  "T1056.001": "Keylogging",
  "T1056.002": "GUI Input Capture",
  T1057: "Process Discovery",
  T1059: "Command and Scripting Interpreter",
  "T1059.001": "PowerShell",
  "T1059.002": "AppleScript",
  "T1059.003": "Windows Command Shell",
  "T1059.004": "Unix Shell",
  "T1059.005": "Visual Basic",
  T1068: "Exploitation for Privilege Escalation",
  T1070: "Indicator Removal",
  "T1070.004": "File Deletion",
  "T1070.006": "Timestomp",
  T1071: "Application Layer Protocol",
  "T1071.001": "Web Protocols",
  "T1071.004": "DNS",
  T1082: "System Information Discovery",
  T1090: "Proxy",
  "T1090.002": "External Proxy",
  "T1090.003": "Multi-hop Proxy",
  T1095: "Non-Application Layer Protocol",
  T1102: "Web Service",
  "T1102.001": "Dead Drop Resolver",
  "T1102.002": "Bidirectional Communication",
  T1105: "Ingress Tool Transfer",
  T1106: "Native API",
  T1112: "Modify Registry",
  T1113: "Screen Capture",
  T1114: "Email Collection",
  "T1114.001": "Local Email Collection",
  T1115: "Clipboard Data",
  T1119: "Automated Collection",
  T1125: "Video Capture",
  T1127: "Trusted Developer Utilities Proxy Execution",
  "T1127.001": "MSBuild",
  T1140: "Deobfuscate/Decode Files or Information",
  T1189: "Drive-by Compromise",
  T1190: "Exploit Public-Facing Application",
  T1197: "BITS Jobs",
  T1203: "Exploitation for Client Execution",
  T1204: "User Execution",
  "T1204.002": "Malicious File",
  T1205: "Traffic Signaling",
  "T1205.002": "Socket Filters",
  T1210: "Exploitation of Remote Services",
  T1218: "System Binary Proxy Execution",
  "T1218.003": "CMSTP",
  "T1218.005": "Mshta",
  "T1218.007": "Msiexec",
  T1221: "Template Injection",
  T1406: "Obfuscated Files or Information (Mobile)",
  T1412: "Capture SMS Messages (Mobile)",
  T1433: "Access Call Log (Mobile)",
  T1437: "Application Layer Protocol (Mobile)",
  "T1437.001": "Web Protocols (Mobile)",
  T1480: "Execution Guardrails",
  T1485: "Data Destruction",
  T1486: "Data Encrypted for Impact",
  T1489: "Service Stop",
  T1490: "Inhibit System Recovery",
  T1497: "Virtualization/Sandbox Evasion",
  "T1497.001": "System Checks",
  "T1497.003": "Time Based Evasion",
  T1505: "Server Software Component",
  "T1505.003": "Web Shell",
  T1518: "Software Discovery",
  "T1518.001": "Security Software Discovery",
  T1529: "System Shutdown/Reboot",
  T1539: "Steal Web Session Cookie",
  T1542: "Pre-OS Boot",
  T1543: "Create or Modify System Process",
  "T1543.001": "Launch Agent",
  "T1543.002": "Systemd Service",
  "T1543.003": "Windows Service",
  "T1543.004": "Launch Daemon",
  T1546: "Event Triggered Execution",
  "T1546.003": "WMI Event Subscription",
  "T1546.004": "Unix Shell Configuration Modification",
  "T1546.010": "AppInit DLLs",
  T1547: "Boot or Logon Autostart Execution",
  "T1547.001": "Registry Run Keys / Startup Folder",
  T1548: "Abuse Elevation Control Mechanism",
  "T1548.002": "Bypass User Account Control",
  T1552: "Unsecured Credentials",
  "T1552.002": "Credentials in Registry",
  "T1552.005": "Cloud Instance Metadata API",
  T1555: "Credentials from Password Stores",
  "T1555.001": "Keychain",
  "T1555.003": "Credentials from Web Browsers",
  T1559: "Inter-Process Communication",
  "T1559.001": "Component Object Model",
  T1560: "Archive Collected Data",
  "T1560.001": "Archive via Utility",
  "T1560.002": "Archive via Library",
  T1562: "Impair Defenses",
  "T1562.001": "Disable or Modify Tools",
  "T1562.004": "Disable or Modify System Firewall",
  T1564: "Hide Artifacts",
  "T1564.001": "Hidden Files and Directories",
  "T1564.003": "Hidden Window",
  T1566: "Phishing",
  "T1566.001": "Spearphishing Attachment",
  T1567: "Exfiltration Over Web Service",
  T1573: "Encrypted Channel",
  "T1573.001": "Symmetric Cryptography",
  "T1573.002": "Asymmetric Cryptography",
  T1574: "Hijack Execution Flow",
  "T1574.001": "DLL Search Order Hijacking",
  T1610: "Deploy Container",
  T1614: "System Location Discovery",
  "T1614.001": "System Language Discovery",
  T1620: "Reflective Code Loading",
  T1622: "Debugger Evasion",
};

export interface TechniqueInfo {
  id: string;
  name: string | null;
  /** Name of the parent technique for sub-techniques (T1059.001 → Command and Scripting Interpreter). */
  parentName: string | null;
  url: string;
}

export function describeTechnique(rawId: string): TechniqueInfo {
  const id = rawId.trim().toUpperCase();
  const [base, sub] = id.split(".");
  return {
    id,
    name: TECHNIQUE_NAMES[id] ?? null,
    parentName: sub ? (TECHNIQUE_NAMES[base] ?? null) : null,
    url: `https://attack.mitre.org/techniques/${base}/${sub ? `${sub}/` : ""}`,
  };
}
