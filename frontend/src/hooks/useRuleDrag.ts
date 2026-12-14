/** Pointer drag reordering for the flat routing-rules table.
 *
 * The caller wires `start` to the small drag handle (a span carrying the row's
 * global index) in the first cell; the hook never makes a whole row draggable.
 * Indices are the raw zero-based positions in `rules`, so `onMove(from, to)`
 * can feed the same swap the ↑/↓ buttons use.
 */
import { useCallback, useEffect, useRef, useState } from "react";
import type { PointerEvent as ReactPointerEvent } from "react";
import { canMoveRoutingRule, isCatchAll } from "../routingOrder";
import type { RoutingRule } from "../types";

export interface RuleDrag {
  /** Begin a drag from the span handle at `index`. */
  start: (event: ReactPointerEvent<HTMLElement>, index: number) => void;
  /** Global zero-based index being dragged, or null when idle. */
  from: number | null;
  /** Final land position of the dragged rule, or null when there is no drop. */
  to: number | null;
}

/** 40 px sticky table header + 60 px group header occupy the container top. */
const TOP_EDGE = 40 + 60;
const BOTTOM_EDGE = 24;
const SCROLL_STEP = 8;

/** Whether the rule at `from` may land at final index `to`.
 *
 * A drop is a sequence of adjacent swaps, so every intervening step must be a
 * legal `canMoveRoutingRule` move: the rule stays inside its subject group and
 * neither moves a catch-all nor pushes an exception behind one. `to` is the
 * final position, not an insertion gap; a no-op (`from === to`) is not a move.
 */
export function canMoveRuleTo(rules: RoutingRule[], from: number, to: number): boolean {
  if (!Number.isInteger(from) || !Number.isInteger(to)) return false;
  if (from < 0 || from >= rules.length || to < 0 || to >= rules.length) return false;
  if (from === to) return false;
  // Explicit guards for the two rules the stepper must never touch: the final
  // "everything else" rule and anything from a different subject group (the
  // latter is also re-checked by canMoveRoutingRule on every step below).
  if (isCatchAll(rules[from]) || isCatchAll(rules[to])) return false;
  const working = [...rules];
  const direction: -1 | 1 = to > from ? 1 : -1;
  let current = from;
  while (current !== to) {
    if (!canMoveRoutingRule(working, current, direction)) return false;
    const next = current + direction;
    [working[current], working[next]] = [working[next], working[current]];
    current = next;
  }
  return true;
}

interface Session {
  from: number;
  handle: HTMLElement;
  container: HTMLElement | null;
  target: number | null;
  x: number;
  y: number;
  scrollDir: -1 | 0 | 1;
  raf: number | null;
  detach: () => void;
}

/**
 * Reorder routing rules by dragging their per-row handle. Pointer capture
 * keeps the gesture alive outside the handle; the hovered row is resolved from
 * the point under the cursor (not the event target) so a captured pointer can
 * still target another row. Escape, pointercancel, lost capture, window blur
 * and a change of `rules`/`disabled` all abort without calling `onMove`.
 */
export function useRuleDrag(
  rules: RoutingRule[],
  disabled: boolean,
  onMove: (from: number, to: number) => void,
): RuleDrag {
  const [from, setFrom] = useState<number | null>(null);
  const [to, setTo] = useState<number | null>(null);
  const sessionRef = useRef<Session | null>(null);
  // Read the latest props from stable handlers: the gesture captures its rules
  // object at pointerdown, while onMove may be a fresh closure on every render.
  const rulesRef = useRef(rules);
  const disabledRef = useRef(disabled);
  const onMoveRef = useRef(onMove);
  rulesRef.current = rules;
  disabledRef.current = disabled;
  onMoveRef.current = onMove;

  const cancelDrag = useCallback(() => {
    const session = sessionRef.current;
    if (!session) return;
    sessionRef.current = null;
    if (session.raf !== null && typeof cancelAnimationFrame === "function") {
      cancelAnimationFrame(session.raf);
    }
    session.detach();
    setFrom(null);
    setTo(null);
  }, []);

  const start = useCallback((event: ReactPointerEvent<HTMLElement>, index: number) => {
    if (disabledRef.current || sessionRef.current) return;
    const handle = event.currentTarget;
    if (!handle || !Number.isInteger(index) || index < 0 || index >= rulesRef.current.length) {
      return;
    }

    const container = typeof handle.closest === "function"
      ? handle.closest(".MuiTableContainer-root") as HTMLElement | null
      : null;
    const session: Session = {
      from: index,
      handle,
      container,
      target: index,
      x: typeof event.clientX === "number" ? event.clientX : 0,
      y: typeof event.clientY === "number" ? event.clientY : 0,
      scrollDir: 0,
      raf: null,
      detach: () => {},
    };

    /** Resolve the point to a final index and refresh the edge-scroll state. */
    const applyTarget = (x: number, y: number) => {
      if (sessionRef.current !== session) return;
      session.x = x;
      session.y = y;
      let candidate: number | null = null;
      if (typeof document.elementFromPoint === "function") {
        const element = document.elementFromPoint(x, y);
        const row = element?.closest("tr") ?? null;
        const marker = row?.querySelector("[data-rule-index]") ?? null;
        const raw = marker?.getAttribute("data-rule-index");
        if (raw !== null && raw !== undefined) {
          const hovered = Number(raw);
          if (Number.isInteger(hovered) && hovered >= 0 && hovered < rulesRef.current.length) {
            const box = row!.getBoundingClientRect();
            // Before/after the row midpoint becomes an insertion gap; convert
            // that gap to the final index the rule will occupy after the swap.
            const before = box.height > 0 && y < box.top + box.height / 2;
            const gap = before ? hovered : hovered + 1;
            const finalIndex = gap > session.from ? gap - 1 : gap;
            candidate = finalIndex === session.from
              || canMoveRuleTo(rulesRef.current, session.from, finalIndex)
              ? finalIndex : null;
          }
        }
      }
      session.target = candidate;
      setTo(candidate);

      session.scrollDir = 0;
      if (session.container && typeof session.container.getBoundingClientRect === "function") {
        const box = session.container.getBoundingClientRect();
        if (box.height > 0) {
          if (y - box.top <= TOP_EDGE) session.scrollDir = -1;
          else if (box.bottom - y <= BOTTOM_EDGE) session.scrollDir = 1;
        }
      }
      if (session.scrollDir !== 0 && session.raf === null
        && typeof requestAnimationFrame === "function") {
        session.raf = requestAnimationFrame(tick);
      }
    };

    /** One auto-scroll frame; `applyTarget` queues the next one if still at an edge. */
    const tick = () => {
      if (sessionRef.current !== session) return;
      session.raf = null;
      if (session.scrollDir === 0 || !session.container) return;
      session.container.scrollTop += session.scrollDir * SCROLL_STEP;
      applyTarget(session.x, session.y);
    };

    const onPointerMove = (event: PointerEvent) => applyTarget(event.clientX, event.clientY);
    const finish = (commit: boolean, event?: PointerEvent) => {
      if (sessionRef.current !== session) return;
      if (commit && event && typeof event.clientY === "number") {
        applyTarget(event.clientX, event.clientY);
      }
      const origin = session.from;
      const target = session.target;
      cancelDrag();
      // A click (pointerdown + pointerup on the same spot) leaves target ===
      // from, so it never reaches this call.
      if (commit && target !== null && target !== origin
        && canMoveRuleTo(rulesRef.current, origin, target)) {
        onMoveRef.current(origin, target);
      }
    };
    const onPointerUp = (event: PointerEvent) => finish(true, event);
    const onPointerCancel = () => finish(false);
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        finish(false);
      }
    };
    const onBlur = () => finish(false);
    const onLostCapture = () => finish(false);

    session.detach = () => {
      document.removeEventListener("pointermove", onPointerMove);
      document.removeEventListener("pointerup", onPointerUp);
      document.removeEventListener("pointercancel", onPointerCancel);
      document.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("blur", onBlur);
      handle.removeEventListener("lostpointercapture", onLostCapture);
    };
    document.addEventListener("pointermove", onPointerMove);
    document.addEventListener("pointerup", onPointerUp);
    document.addEventListener("pointercancel", onPointerCancel);
    document.addEventListener("keydown", onKeyDown);
    window.addEventListener("blur", onBlur);
    handle.addEventListener("lostpointercapture", onLostCapture);
    if (typeof handle.setPointerCapture === "function" && typeof event.pointerId === "number") {
      try {
        handle.setPointerCapture(event.pointerId);
      } catch {
        // Not implemented by every DOM shim; listeners still work without it.
      }
    }

    sessionRef.current = session;
    setFrom(index);
    setTo(index);
  }, []);

  // Invalidate a live gesture when its inputs change (including unmount).
  useEffect(() => () => cancelDrag(), [rules, disabled, cancelDrag]);

  return { start, from, to };
}
