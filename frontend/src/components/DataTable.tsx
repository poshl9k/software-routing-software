import {
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
} from "@mui/material";
import type { ReactNode } from "react";
import { EmptyState } from "./EmptyState";

/** `null` is a quiet group gap; `{cells, className}` styles one row. */
export type DataTableRow = ReactNode[] | {
  cells: ReactNode[];
  key?: string;
  className?: string;
  /** One full-width group heading or auxiliary row. */
  span?: boolean;
  /** Pointer shortcut only. Keep the equivalent keyboard button in a cell. */
  onActivate?: () => void;
} | null;

const cellsOf = (row: Exclude<DataTableRow, null>): ReactNode[] =>
  Array.isArray(row) ? row : row.cells;

/** Read-only table. Renders `empty` (or a default) when there are no rows. */
export function DataTable({
  heads,
  rows,
  empty,
}: {
  heads: string[];
  rows: DataTableRow[];
  empty?: ReactNode;
}) {
  return (
    <TableContainer>
      <Table>
        <TableHead>
          <TableRow>
            {heads.map((h) => (
              <TableCell key={h}>{h}</TableCell>
            ))}
          </TableRow>
        </TableHead>
        <TableBody>
          {rows.length ? (
            rows.map((row, i) => row === null ? (
              <TableRow key={i} aria-hidden="true">
                <TableCell colSpan={heads.length} sx={{ p: 0, height: 10, border: 0 }} />
              </TableRow>
            ) : (
              <TableRow key={Array.isArray(row) ? i : row.key ?? i}
                className={Array.isArray(row) ? undefined : row.className}
                onClick={Array.isArray(row) || !row.onActivate ? undefined : (event) => {
                  if (event.defaultPrevented || !(event.target instanceof Element) ||
                    event.target.closest('button, input, a, label, [data-no-activate]') ||
                    window.getSelection()?.toString()) return;
                  row.onActivate?.();
                }}>
                {cellsOf(row).map((cell, j) => (
                  <TableCell key={j} colSpan={!Array.isArray(row) && row.span ? heads.length : undefined}>
                    {cell ?? "—"}
                  </TableCell>
                ))}
              </TableRow>
            ))
          ) : (
            <TableRow>
              <TableCell colSpan={heads.length} sx={{ py: 0 }}>
                {empty ?? <EmptyState>Нет записей</EmptyState>}
              </TableCell>
            </TableRow>
          )}
        </TableBody>
      </Table>
    </TableContainer>
  );
}