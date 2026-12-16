/**
 * All user-facing UI copy lives here (English). Screens import from this file
 * instead of hard-coding text, so wording stays consistent and a second
 * language can be added later by swapping this module.
 *
 * Conventions: sentence case for labels, no trailing periods on buttons,
 * product terms (QuickScan, Stage 1/2, IOC, TLP, MITRE ATT&CK) kept as-is.
 */
export const strings = {
  app: {
    name: "KacaBox",
    tagline: "SOC malware sandbox",
    description: "Self-hosted hybrid malware analysis sandbox for SOC and blue teams",
  },

  nav: {
    overview: "Overview",
    samples: "Samples",
    systemHealth: "System health",
    settings: "Settings",
    signOut: "Sign out",
    commandPalette: "Search or jump to…",
    submitSample: "Submit sample",
    workspace: "Workspace",
    recentSamples: "Recent samples",
    liveSessions: "Recent sessions",
    liveCockpit: "Live cockpit",
    sample: "Sample",
    toggleSidebar: "Toggle sidebar",
    account: "Account",
  },

  roles: {
    admin: "Admin",
    analyst: "Analyst",
    readonly: "Read-only",
  },

  shell: {
    apiOnline: "API online",
    apiOffline: "API unreachable",
    apiChecking: "Checking API…",
    systemStatus: "System status",
    egress: "Guest egress",
    realInternetWarning: "Samples detonated now can reach the real internet.",
    offlineOnly: "Guests stay offline.",
    batchSandbox: "Batch sandbox (CAPEv2)",
    connectors: "Connectors",
    enabled: "Enabled",
    disabled: "Disabled",
    configNote: "Shows what is configured on the server. Live connectivity is not probed here.",
  },

  session: {
    checking: "Checking your session…",
    offlineTitle: "Cannot reach the KacaBox API",
    offlineBody: "Your session could not be verified. Check that the backend is running, then try again.",
    readOnlyNotice: "Read-only account — submitting, detonating, sharing and notes are disabled.",
  },

  palette: {
    title: "Command palette",
    description: "Search samples or jump to a page",
    placeholder: "Search samples by hash, file name, IOC… or type a command",
    samples: "Samples",
    recent: "Recent",
    navigate: "Navigate",
    account: "Account",
    searching: "Searching…",
    noResults: "No matching samples or commands.",
    openByHash: "Open sample by SHA-256",
    searchHint: "Type at least 2 characters to search samples",
  },

  verdict: {
    malicious: "Malicious",
    suspicious: "Suspicious",
    clean: "Clean",
    unknown: "Unknown",
  },

  severity: {
    malicious: "Malicious",
    suspicious: "Suspicious",
    info: "Info",
  },

  tlp: {
    label: "Traffic Light Protocol",
    "TLP:CLEAR": "Disclosure is not limited",
    "TLP:GREEN": "Limited disclosure, community-wide",
    "TLP:AMBER": "Limited disclosure, organization and its clients",
    "TLP:AMBER+STRICT": "Limited disclosure, organization only",
    "TLP:RED": "For the eyes and ears of individual recipients only",
  },

  actions: {
    copy: "Copy",
    copied: "Copied",
    copyAll: "Copy all",
    defang: "Defang",
    refang: "Refang",
    download: "Download",
    export: "Export",
    cancel: "Cancel",
    confirm: "Confirm",
    close: "Close",
    retry: "Retry",
    save: "Save",
    search: "Search",
    clearFilters: "Clear filters",
    loadMore: "Load more",
    viewDetails: "View details",
    detonate: "Detonate",
    openCockpit: "Open cockpit",
  },

  upload: {
    title: "Submit a sample",
    dropzone: "Drop files here or browse",
    hint: "Executables, documents, scripts, archives, PCAPs and more — analyzed statically in seconds.",
    reanalyze: "Re-analyze if already known",
    analyzing: "Running QuickScan…",
    deduplicated: "Already analyzed — showing the existing report",
  },

  search: {
    placeholder: "Search by hash, filename, domain, IP, family or YARA rule",
    allVerdicts: "All verdicts",
    minScore: "Minimum score",
  },

  empty: {
    noSamples: "No samples yet",
    noSamplesHint: "Submit a file to run Stage 1 QuickScan and it will appear here.",
    noResults: "No samples match your filters",
    noResultsHint: "Try a different hash, filename or IOC, or clear the filters.",
    noIndicators: "No indicators triggered",
    noIocs: "No IOCs extracted",
    noNotes: "No analyst notes yet",
    noEvents: "No events in this view yet",
  },

  auth: {
    title: "Sign in to KacaBox",
    subtitle: "Use your local analyst account.",
    email: "Email",
    password: "Password",
    showPassword: "Show password",
    hidePassword: "Hide password",
    capsLock: "Caps Lock is on",
    submit: "Sign in",
    submitting: "Signing in…",
    sessionExpired: "Your session has expired. Please sign in again.",
    signedOut: "You have been signed out.",
    invalidCredentials: "Incorrect email or password.",
    invalidEmail: "Enter a valid email address.",
    authorizedOnly: "Authorized personnel only. Handle every sample as live malware.",
    heroEyebrow: "Glass Box",
    heroTitle: "See inside every sample.",
    heroBody:
      "Static triage in seconds, interactive KVM detonation with live telemetry, and one-click sharing to your threat-intel stack.",
    features: [
      "Stage 1 QuickScan — static analyzers, YARA and IOC extraction",
      "Stage 2 detonation — live VM, process tree and network telemetry",
      "Intel graph, MITRE ATT&CK mapping and STIX 2.1 export",
    ],
  },

  errors: {
    generic: "Something went wrong. Please try again.",
    network: "Cannot reach the KacaBox API. Check that the backend is running.",
    forbidden: "Your role does not allow this action.",
    notFound: "Not found",
  },

  safety: {
    quarantineTitle: "Download live malware?",
    quarantineBody:
      "The sample is delivered inside a password-protected ZIP (password: infected). Only open it on an isolated analysis machine.",
    egressWarning: "This network mode lets the sample reach the real internet.",
  },
} as const;

export type Strings = typeof strings;
