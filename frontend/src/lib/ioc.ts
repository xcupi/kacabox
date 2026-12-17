/**
 * IOC helpers: defanging keeps indicators safe to paste into tickets, chat and
 * email without creating clickable links. Refanging restores them for tooling.
 */

export type IocKind = "url" | "domain" | "ip" | "email" | "hash" | "other";

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?$/;
const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i;
const URL_SCHEME = /^[a-z][a-z0-9+.-]*:\/\//i;
const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const DOMAIN = /^(?=.{1,253}$)(?:[a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;

export function detectIocKind(value: string): IocKind {
  const v = value.trim();
  if (HASH.test(v)) return "hash";
  if (URL_SCHEME.test(v)) return "url";
  if (IPV4.test(v)) return "ip";
  if (EMAIL.test(v)) return "email";
  if (DOMAIN.test(v)) return "domain";
  return "other";
}

/**
 * "https://c2.evil.com/x" -> "hxxps[://]c2[.]evil[.]com/x"   (CyberChef-style)
 * "10.0.0.1"              -> "10[.]0[.]0[.]1"
 * "user@evil.com"         -> "user[@]evil[.]com"
 * Hashes are returned unchanged (they are not navigable).
 */
export function defang(value: string): string {
  const v = value.trim();
  const kind = detectIocKind(v);
  if (kind === "hash" || kind === "other") return v;

  if (kind === "url") {
    const schemeEnd = v.indexOf("://");
    const scheme = v.slice(0, schemeEnd).replace(/^http/i, (m) => (m === "HTTP" ? "HXXP" : "hxxp"));
    const rest = v.slice(schemeEnd + 3);
    const slash = rest.indexOf("/");
    const host = slash === -1 ? rest : rest.slice(0, slash);
    const path = slash === -1 ? "" : rest.slice(slash);
    return `${scheme}[://]${host.replace(/\./g, "[.]")}${path}`;
  }
  if (kind === "email") {
    return v.replace("@", "[@]").replace(/\./g, "[.]");
  }
  return v.replace(/\./g, "[.]");
}

/** Reverse of {@link defang}; tolerant of common variants like (.) and [dot]. */
export function refang(value: string): string {
  return value
    .trim()
    .replace(/\[:\/\/\]/g, "://")
    .replace(/^hxxp/i, (m) => (m === "HXXP" ? "HTTP" : "http"))
    .replace(/\[\.\]|\(\.\)|\[dot\]|\(dot\)/gi, ".")
    .replace(/\[@\]|\[at\]|\(at\)/gi, "@");
}
