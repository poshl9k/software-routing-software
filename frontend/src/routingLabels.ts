/** Human-facing caption for an interface used as a routing subject.
 *
 * Shared descriptions are fine: the system name always identifies the link.
 */
import type { Configuration } from "./types";

export function interfaceCaption(configuration: Configuration, name: string): string {
  const interfaces = configuration.interfaces ?? [];
  const match = interfaces.find((item) => item.name === name);
  const description = match?.description?.trim();
  return description && description !== name ? `${name} (${description})` : name;
}

export function tunnelCaption(configuration: Configuration, name: string): string {
  const iface = configuration.tunnels?.find((item) => item.name === name)?.interface;
  if (!iface) return name;
  const caption = interfaceCaption(configuration, iface);
  if (name === iface) return caption;
  return caption === iface ? name : `${name} · ${caption}`;
}
