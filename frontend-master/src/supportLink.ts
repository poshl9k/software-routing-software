// Carry only a ticket number, never a caller-provided return URL.
export function ticketNumber(value: string): number | null {
  const id = Number(value);
  return /^[1-9]\d*$/.test(value) && Number.isSafeInteger(id) ? id : null;
}

export function linkedTicket(search: string): number | null {
  const values = new URLSearchParams(search).getAll("ticket");
  return values.length === 1 ? ticketNumber(values[0]) : null;
}

export function ticketPath(path: "/" | "/login", id: number | null): string {
  return id === null ? path : `${path}?ticket=${id}`;
}
