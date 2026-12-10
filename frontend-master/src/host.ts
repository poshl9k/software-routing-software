export type HostMode = "public" | "portal" | "admin";

// Pure host classification: the installer publishes the same bundle on three
// subdomains, and each host gets its own route tree. The hostname argument is
// explicit so the mapping can be unit-tested without touching window.location.
export function hostMode(hostname: string = window.location.hostname): HostMode {
  const host = hostname.toLowerCase();
  if (host.startsWith("admin.")) return "admin";
  if (host.startsWith("my.")) return "portal";
  return "public";
}
