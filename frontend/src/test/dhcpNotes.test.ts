import { expect, it, vi } from "vitest";
import { ApiError } from "../api";
import { dhcpNotesApi } from "../dhcpNotes";

const MAC = "3c:6a:a7:0d:5e:11";

it("reads the notes state with cookies and no-store cache behaviour on the server", async () => {
  const payload = { notes: [{ mac: MAC, note: "Телефон" }], revision: 4 };
  const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify(payload)));
  vi.stubGlobal("fetch", fetch);
  await expect(dhcpNotesApi.list()).resolves.toEqual(payload);
  expect(fetch).toHaveBeenCalledWith("/api/dhcp/notes", expect.objectContaining({
    credentials: "include",
  }));
});

it("sends one trimmed note with the revision the client saw", async () => {
  const payload = { notes: [{ mac: MAC, note: "Телефон Алины" }], revision: 1 };
  const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify(payload)));
  vi.stubGlobal("fetch", fetch);
  await expect(dhcpNotesApi.save(MAC.toUpperCase(), " Телефон Алины ", 0)).resolves.toEqual(payload);
  expect(fetch).toHaveBeenCalledWith(
    `/api/dhcp/notes/${encodeURIComponent(MAC.toUpperCase())}`,
    expect.objectContaining({
      method: "PUT",
      credentials: "include",
      body: JSON.stringify({ note: " Телефон Алины ", expected_revision: 0 }),
    }),
  );
});

it("keeps a 409 conflict as a typed ApiError for the editor to surface", async () => {
  const fetch = vi.fn().mockResolvedValue(new Response(JSON.stringify({
    code: "dhcp_notes.revision_conflict", message: "Конфликт ревизии", details: [],
  }), { status: 409 }));
  vi.stubGlobal("fetch", fetch);
  await expect(dhcpNotesApi.save(MAC, "другая", 0)).rejects.toMatchObject({
    status: 409,
    code: "dhcp_notes.revision_conflict",
  } satisfies Partial<ApiError>);
});
