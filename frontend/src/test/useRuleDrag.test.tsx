import { act, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { RoutingRule } from "../types";
import { canMoveRuleTo, useRuleDrag } from "../hooks/useRuleDrag";

const rule = (name: string, iface: string, overrides: Partial<RoutingRule> = {}): RoutingRule => ({
  name,
  subject: { kind: "interface", interface: iface },
  ip_cidr: ["203.0.113.1/32"],
  domain_suffix: [],
  domain_exact: [],
  rule_sets: [],
  exit: { kind: "direct" },
  ...overrides,
});

const rest = (iface: string): RoutingRule =>
  rule(`${iface}_rest`, iface, { ip_cidr: ["0.0.0.0/0"] });

const sameGroup = (n: number): RoutingRule[] =>
  Array.from({ length: n }, (_, i) => rule(`r${i}`, "vlan3"));

function rect(top: number, height: number): DOMRect {
  return {
    top, bottom: top + height, height, left: 0, right: 200, width: 200,
    x: 0, y: top, toJSON: () => ({}),
  } as DOMRect;
}

interface HarnessProps {
  rules: RoutingRule[];
  disabled?: boolean;
  onMove: (from: number, to: number) => void;
}

/** Minimal real table: a span handle in the first cell of every row. */
function Harness({ rules, disabled = false, onMove }: HarnessProps) {
  const { start, from, to } = useRuleDrag(rules, disabled, onMove);
  return (
    <div className="MuiTableContainer-root">
      <output data-testid="state">{from === null ? "" : from}:{to === null ? "" : to}</output>
      <table>
        <tbody>
          {rules.map((item, index) => (
            <tr key={item.name}>
              <td>
                <span
                  data-testid={`handle-${index}`}
                  data-rule-index={index}
                  onPointerDown={(event) => start(event, index)}
                >⠿</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

interface Table {
  container: HTMLElement;
  rows: HTMLTableRowElement[];
  hover: (index: number | null) => void;
  rerender: (props: HarnessProps) => void;
  unmount: () => void;
}

function mountTable(rules: RoutingRule[], onMove: (from: number, to: number) => void,
  disabled = false): Table {
  const view = render(<Harness rules={rules} disabled={disabled} onMove={onMove} />);
  const container = view.container.querySelector(".MuiTableContainer-root") as HTMLElement;
  const rows = Array.from(view.container.querySelectorAll("tr"));
  rows.forEach((row, i) => {
    Object.defineProperty(row, "getBoundingClientRect", {
      value: () => rect(i * 40, 40), configurable: true,
    });
  });
  Object.defineProperty(container, "getBoundingClientRect", {
    value: () => rect(0, 400), configurable: true,
  });
  let hovered: number | null = null;
  Object.defineProperty(document, "elementFromPoint", {
    configurable: true,
    writable: true,
    value: () => hovered === null ? null : rows[hovered].querySelector("span"),
  });
  return {
    container,
    rows,
    hover: (index) => { hovered = index; },
    rerender: (props) => {
      view.rerender(<Harness {...props} />);
      // Re-attach layout stubs to the fresh DOM nodes.
      const freshRows = Array.from(view.container.querySelectorAll("tr"));
      freshRows.forEach((row, i) => {
        Object.defineProperty(row, "getBoundingClientRect", {
          value: () => rect(i * 40, 40), configurable: true,
        });
      });
      rows.length = 0;
      rows.push(...freshRows);
    },
    unmount: () => view.unmount(),
  };
}

const state = () => screen.getByTestId("state").textContent;
const down = (index: number) => fireEvent.pointerDown(screen.getByTestId(`handle-${index}`),
  { pointerId: 1, clientX: 10, clientY: 10 });
const move = (clientY: number) => fireEvent.pointerMove(document,
  { pointerId: 1, clientX: 10, clientY });
const up = (clientY: number) => fireEvent.pointerUp(document,
  { pointerId: 1, clientX: 10, clientY });

beforeEach(() => {
  // jsdom's PointerEvent drops MouseEvent coordinates; keep pointerId too.
  vi.stubGlobal("PointerEvent", class extends MouseEvent {
    readonly pointerId: number;
    constructor(type: string, init: PointerEventInit = {}) {
      super(type, init);
      this.pointerId = init.pointerId ?? 1;
    }
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  Reflect.deleteProperty(document, "elementFromPoint");
});

describe("canMoveRuleTo", () => {
  it("allows a swap to a final index reached by several legal steps", () => {
    const rules = sameGroup(4);
    expect(canMoveRuleTo(rules, 0, 3)).toBe(true);
    expect(canMoveRuleTo(rules, 3, 0)).toBe(true);
    expect(canMoveRuleTo(rules, 1, 2)).toBe(true);
  });

  it("rejects out-of-range, non-integer and no-op positions", () => {
    const rules = sameGroup(3);
    expect(canMoveRuleTo(rules, -1, 1)).toBe(false);
    expect(canMoveRuleTo(rules, 0, 3)).toBe(false);
    expect(canMoveRuleTo(rules, 0.5, 1)).toBe(false);
    expect(canMoveRuleTo(rules, 0, 0)).toBe(false);
  });

  it("blocks a move into another subject group", () => {
    const rules = [rule("a", "vlan3"), rule("b", "vlan3"), rule("c", "vlan4")];
    expect(canMoveRuleTo(rules, 0, 2)).toBe(false);
    expect(canMoveRuleTo(rules, 1, 2)).toBe(false);
  });

  it("checks every intervening step, not only the endpoints", () => {
    const rules = [
      rule("a", "vlan3"), rule("b", "vlan4"), rule("c", "vlan3"),
    ];
    expect(canMoveRuleTo(rules, 2, 0)).toBe(false);
  });

  it("never moves a catch-all or pushes an exception past it", () => {
    const before = [rule("a", "vlan3"), rule("b", "vlan3"), rest("vlan3")];
    expect(canMoveRuleTo(before, 0, 2)).toBe(false);
    expect(canMoveRuleTo([rest("vlan3"), rule("a", "vlan3")], 0, 1)).toBe(false);
    expect(canMoveRuleTo(before, 0, 1)).toBe(true);
  });
});

describe("useRuleDrag", () => {
  it("marks the origin on pointerdown and does not move on a click", () => {
    const onMove = vi.fn();
    const table = mountTable(sameGroup(3), onMove);
    table.hover(0);
    down(0);
    expect(state()).toBe("0:0");
    up(10);
    expect(onMove).not.toHaveBeenCalled();
    expect(state()).toBe(":");
  });

  it("turns a mid-row drop into a final index and commits it on pointerup", () => {
    const onMove = vi.fn();
    const table = mountTable(sameGroup(4), onMove);
    table.hover(2);
    down(0);
    // Top half of row 2 -> insertion before it -> final index 1.
    move(90);
    expect(state()).toBe("0:1");
    // Bottom half of row 2 -> insertion after it -> final index 2.
    move(110);
    expect(state()).toBe("0:2");
    up(110);
    expect(onMove).toHaveBeenCalledExactlyOnceWith(0, 2);
    expect(state()).toBe(":");
  });

  it("does not move when the pointer is outside a rule row", () => {
    const onMove = vi.fn();
    const table = mountTable(sameGroup(3), onMove);
    down(0);
    table.hover(null);
    move(200);
    expect(state()).toBe("0:");
    up(200);
    expect(onMove).not.toHaveBeenCalled();
  });

  it("refuses a drop across groups or past a catch-all", () => {
    const onMove = vi.fn();
    const cross = mountTable([rule("a", "vlan3"), rule("b", "vlan4")], onMove);
    cross.hover(1);
    down(0);
    move(70);
    expect(state()).toBe("0:");
    up(70);
    expect(onMove).not.toHaveBeenCalled();
    cross.unmount();

    const catchAll = mountTable([rule("a", "vlan3"), rest("vlan3")], onMove);
    catchAll.hover(1);
    down(0);
    // Bottom half of the catch-all row would push it out of last place.
    move(70);
    expect(state()).toBe("0:");
    up(70);
    expect(onMove).not.toHaveBeenCalled();
  });

  it.each([
    ["escape", () => fireEvent.keyDown(document, { key: "Escape" })],
    ["pointercancel", () => fireEvent.pointerCancel(document, { pointerId: 1 })],
    ["lost capture", () => act(() => {
      screen.getByTestId("handle-0").dispatchEvent(new Event("lostpointercapture"));
    })],
    ["blur", () => act(() => window.dispatchEvent(new Event("blur")))],
  ])("cancels the drag on %s without calling onMove", (_label, cancel) => {
    const onMove = vi.fn();
    const table = mountTable(sameGroup(3), onMove);
    table.hover(2);
    down(0);
    move(110);
    expect(state()).toBe("0:2");
    cancel();
    expect(state()).toBe(":");
    up(110);
    expect(onMove).not.toHaveBeenCalled();
  });

  it("ignores pointerdown while disabled", () => {
    const onMove = vi.fn();
    const table = mountTable(sameGroup(3), onMove, true);
    table.hover(2);
    down(0);
    expect(state()).toBe(":");
    up(110);
    expect(onMove).not.toHaveBeenCalled();
  });

  it("invalidates an active drag when disabled or rules change", () => {
    const onMove = vi.fn();
    const table = mountTable(sameGroup(3), onMove);
    table.hover(2);
    down(0);
    move(110);
    expect(state()).toBe("0:2");
    table.rerender({ rules: sameGroup(3), disabled: true, onMove });
    expect(state()).toBe(":");
    up(110);
    expect(onMove).not.toHaveBeenCalled();

    // The same holds when only the rules array identity changes.
    table.rerender({ rules: sameGroup(3), disabled: false, onMove });
    table.hover(2);
    down(0);
    move(110);
    expect(state()).toBe("0:2");
    table.rerender({ rules: sameGroup(3), disabled: false, onMove });
    expect(state()).toBe(":");
    up(110);
    expect(onMove).not.toHaveBeenCalled();
  });

  it("auto-scrolls near the viewport edge and stops after the drop", () => {
    const frames: FrameRequestCallback[] = [];
    vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => {
      frames.push(cb);
      return frames.length;
    });
    vi.stubGlobal("cancelAnimationFrame", () => {});
    const pump = () => { const batch = frames.splice(0); batch.forEach((cb) => cb(0)); };
    const onMove = vi.fn();
    const table = mountTable(sameGroup(5), onMove);
    table.hover(4);
    const page = document.documentElement;
    vi.stubGlobal("innerHeight", 800);
    down(0);
    move(790);
    expect(page.scrollTop).toBe(0);
    pump();
    expect(page.scrollTop).toBeGreaterThan(0);
    expect(table.container.scrollTop).toBe(0);
    const afterScroll = page.scrollTop;
    up(790);
    pump();
    expect(page.scrollTop).toBe(afterScroll);
    page.scrollTop = 0;
  });
});
