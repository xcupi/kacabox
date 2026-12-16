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
