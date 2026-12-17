/**
 * Host egress modes (NETWORK_EGRESS_MODE, switched with infra/network/switch-route.sh).
 * Descriptions follow docs/architecture.md. "realInternet" flags modes where a
 * detonated sample can reach live infrastructure (and may tip off its operator).
 */

export interface EgressModeInfo {
  label: string;
  short: string;
  description: string;
  realInternet: boolean;
}

const MODES: Record<string, EgressModeInfo> = {
  inetsim_only: {
    label: "Simulated internet (INetSim)",
    short: "INetSim",
    description: "All DNS, HTTP(S), SMTP and FTP from guests is answered by the local INetSim. Nothing leaves the host.",
    realInternet: false,
  },
  tor_and_inetsim: {
    label: "Tor egress with INetSim fallback",
    short: "Tor",
    description: "Guest traffic is routed through Tor; INetSim answers what Tor cannot carry.",
    realInternet: true,
  },
  wireguard_killswitch: {
    label: "WireGuard egress (kill-switch)",
    short: "WireGuard",
    description: "Guest traffic leaves only through the wg0 tunnel. If the tunnel drops, all guest outbound traffic is blocked.",
    realInternet: true,
  },
};

export function describeEgressMode(mode: string | null | undefined): EgressModeInfo {
  if (mode && MODES[mode]) return MODES[mode];
  return {
    label: mode ? mode.replace(/_/g, " ") : "Unknown",
    short: mode ? mode.split("_")[0] : "Unknown",
    description: "Egress mode reported by the API.",
    realInternet: false,
  };
}
