// The picker of pinpoint, for web content that a product embeds.
//
// The host evaluates this script in an isolated world of the page, where the
// global function `pinpointPick` sends one reply to the host. The picker
// outlines the element with an address under the pointer and shows its label.
// A click picks that element, a drag picks a region, and Escape cancels. Each
// ends the picker and sends one reply as JSON text. The host stops the picker
// without a reply through `globalThis.pinpointPicker.stop()`.
//
// An element has an address when it is a link to a hash route (`href="#/..."`),
// or has a `data-ref` or a `data-report-target` attribute, in that order. The
// pick is the nearest such element at the pointer. A click where no element has
// an address picks the page, with its hash route.
//
// While it runs, the picker dims the page as the overlay of point mode dims the
// window around the page.
//
// The page can have a strict Content Security Policy. So the picker styles its
// overlay only through the `style` object of each element, which the policy
// allows, and loads nothing.
(() => {
  "use strict";

  const BINDING = "pinpointPick";
  // The distance in CSS pixels that a press moves before it is a drag.
  const DRAG_DISTANCE = 4;
  // The longest label in characters. A container element can hold the text of
  // a whole page.
  const LABEL_CHARS = 120;
  const ACCENT = "#e5484d";
  // The dim of the page: the dim of the overlay of pinpoint-egui over the
  // window, so the page and the window around it dim alike.
  const DIM = "rgba(0, 0, 0, 0.431)";

  const reply = globalThis[BINDING];
  if (typeof reply !== "function") {
    throw new Error(`the picker has no reply function ${BINDING}`);
  }
  globalThis.pinpointPicker?.stop();

  const style = (element, properties) => Object.assign(element.style, properties);
  const box = (element, rect) =>
    style(element, {
      display: "block",
      left: `${rect.x}px`,
      top: `${rect.y}px`,
      width: `${rect.width}px`,
      height: `${rect.height}px`,
    });

  const root = document.createElement("div");
  const outline = document.createElement("div");
  const region = document.createElement("div");
  const chip = document.createElement("div");
  style(root, {
    position: "fixed",
    inset: "0",
    pointerEvents: "none",
    zIndex: "2147483647",
    cursor: "crosshair",
    background: DIM,
  });
  style(outline, {
    position: "fixed",
    display: "none",
    boxSizing: "border-box",
    border: `2px solid ${ACCENT}`,
    borderRadius: "3px",
    background: "rgba(229, 72, 77, 0.08)",
  });
  style(region, {
    position: "fixed",
    display: "none",
    boxSizing: "border-box",
    border: `2px dashed ${ACCENT}`,
    background: "rgba(229, 72, 77, 0.12)",
  });
  style(chip, {
    position: "fixed",
    display: "none",
    maxWidth: "60vw",
    padding: "2px 6px",
    borderRadius: "3px",
    background: ACCENT,
    color: "#fff",
    font: "12px/1.4 system-ui, sans-serif",
    whiteSpace: "nowrap",
    overflow: "hidden",
    textOverflow: "ellipsis",
  });
  root.append(outline, region, chip);
  document.documentElement.append(root);

  const rectOf = (rect) => ({ x: rect.left, y: rect.top, width: rect.width, height: rect.height });
  const viewport = () => ({ width: innerWidth, height: innerHeight });
  const labelOf = (element) => {
    const text =
      element.getAttribute("aria-label") || element.getAttribute("title") || element.innerText || "";
    const label = text.replace(/\s+/g, " ").trim();
    return label.length > LABEL_CHARS ? `${label.slice(0, LABEL_CHARS - 1)}…` : label;
  };
  const addressOf = (element) => {
    const href = element.getAttribute("href");
    if (element.localName === "a" && href?.startsWith("#/")) {
      return { kind: "route", address: href };
    }
    const ref = element.getAttribute("data-ref");
    if (ref) {
      return { kind: "ref", address: ref };
    }
    const target = element.getAttribute("data-report-target");
    if (target) {
      return { kind: "report_target", address: target };
    }
    return null;
  };
  // Returns the nearest element with an address at a point, with its address.
  const targetAt = (x, y) => {
    for (let element = document.elementFromPoint(x, y); element; element = element.parentElement) {
      const address = element === root ? null : addressOf(element);
      if (address) {
        return { element, target: address };
      }
    }
    return null;
  };

  let pointer = null;
  let press = null;

  const hover = () => {
    const found = pointer && targetAt(pointer.x, pointer.y);
    if (!found) {
      outline.style.display = "none";
      chip.style.display = "none";
      return;
    }
    const rect = rectOf(found.element.getBoundingClientRect());
    box(outline, rect);
    chip.textContent = labelOf(found.element) || found.target.address;
    const above = rect.y >= 22;
    style(chip, {
      display: "block",
      left: `${Math.max(rect.x, 0)}px`,
      top: above ? `${rect.y - 22}px` : `${rect.y + rect.height + 2}px`,
    });
  };

  const dragRect = (end) => ({
    x: Math.min(press.x, end.x),
    y: Math.min(press.y, end.y),
    width: Math.abs(end.x - press.x),
    height: Math.abs(end.y - press.y),
  });

  const pickAt = (x, y) => {
    const found = targetAt(x, y);
    if (found) {
      return {
        kind: "picked",
        target: found.target,
        label: labelOf(found.element),
        rect: rectOf(found.element.getBoundingClientRect()),
        viewport: viewport(),
      };
    }
    return {
      kind: "picked",
      target: { kind: "page", address: location.hash || "#/" },
      label: document.title,
      rect: { x: 0, y: 0, ...viewport() },
      viewport: viewport(),
    };
  };

  const swallow = (event) => {
    event.preventDefault();
    event.stopImmediatePropagation();
  };

  const onMove = (event) => {
    pointer = { x: event.clientX, y: event.clientY };
    if (press) {
      swallow(event);
      if (!press.dragging && Math.hypot(pointer.x - press.x, pointer.y - press.y) >= DRAG_DISTANCE) {
        press.dragging = true;
        outline.style.display = "none";
        chip.style.display = "none";
      }
      if (press.dragging) {
        box(region, dragRect(pointer));
      }
      return;
    }
    hover();
  };
  const onDown = (event) => {
    swallow(event);
    if (event.button === 0) {
      press = { x: event.clientX, y: event.clientY, dragging: false };
    }
  };
  const onUp = (event) => {
    swallow(event);
    if (event.button !== 0 || !press) {
      return;
    }
    const end = { x: event.clientX, y: event.clientY };
    const result = press.dragging
      ? {
          kind: "picked",
          target: { kind: "region" },
          label: "",
          rect: dragRect(end),
          viewport: viewport(),
        }
      : pickAt(end.x, end.y);
    press = null;
    // The browser dispatches the click of this press after the release, in the
    // same task. The listeners stay until a later task, so that the click does
    // not reach the page.
    setTimeout(() => finish(result), 0);
  };
  const onKey = (event) => {
    swallow(event);
    if (event.key === "Escape") {
      finish({ kind: "cancelled" });
    }
  };
  const onScroll = () => {
    if (!press) {
      hover();
    }
  };

  const listeners = [
    ["pointermove", onMove],
    ["pointerdown", onDown],
    ["pointerup", onUp],
    ["mousedown", swallow],
    ["mouseup", swallow],
    ["click", swallow],
    ["auxclick", swallow],
    ["dblclick", swallow],
    ["contextmenu", swallow],
    ["keydown", onKey],
    ["keyup", swallow],
    ["scroll", onScroll],
  ];
  const stop = () => {
    for (const [type, listener] of listeners) {
      removeEventListener(type, listener, true);
    }
    root.remove();
    if (globalThis.pinpointPicker === picker) {
      delete globalThis.pinpointPicker;
    }
  };
  const finish = (result) => {
    stop();
    reply(JSON.stringify(result));
  };
  const picker = { stop };
  for (const [type, listener] of listeners) {
    addEventListener(type, listener, true);
  }
  globalThis.pinpointPicker = picker;
})();
