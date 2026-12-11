/** DHCP client labels: metadata endpoint, separate from configuration drafts. */
import { request } from "./api";

export interface DHCPClientNote {
  mac: string;
  note: string;
}

export interface DHCPNotesState {
  notes: DHCPClientNote[];
  revision: number;
}

export const dhcpNotesApi = {
  list: (signal?: AbortSignal) =>
    request<DHCPNotesState>("/api/dhcp/notes", { signal }),
  /** Empty note clears the label for this MAC. `expectedRevision` is the
   * optimistic-concurrency token; the server answers 409 on a stale value. */
  save: (mac: string, note: string, expectedRevision: number) =>
    request<DHCPNotesState>(`/api/dhcp/notes/${encodeURIComponent(mac)}`, {
      method: "PUT",
      body: JSON.stringify({ note, expected_revision: expectedRevision }),
    }),
};
