// The console of an interactive session: what it keeps of a long session, and
// how much of that it draws.
import { fireEvent, render, screen } from "@testing-library/react";
import { vi } from "vitest";
import type { StreamMessage } from "./api";
import { addMessages, CONSOLE_MESSAGES, CONSOLE_ROWS, NO_MESSAGES, SessionConsole, type SessionLog } from "./SessionConsole";

// jsdom has no element scrolling.
Element.prototype.scrollTo = () => {};

const messages = (from: number, count: number): StreamMessage[] =>
  Array.from({ length: count }, (_, i): StreamMessage => ({
    direction: "received",
    offset_us: from + i,
    kind: "text",
    size: 1,
    preview: `message ${from + i}`,
    preview_is_hex: false,
    preview_truncated: false,
  }));
const previews = (log: SessionLog) => log.messages.map((m) => m.preview);
const show = (log: SessionLog) => <SessionConsole protocol="web_socket" {...log} onSend={vi.fn()} onCancel={vi.fn()} />;
const rows = () => Array.from(document.querySelectorAll(".console-row .payload"), (e) => e.textContent);

describe("the messages a console keeps", () => {
  it("adds batches in order", () => {
    const log = addMessages(addMessages(NO_MESSAGES, { messages: messages(0, 2), left_out: 0 }), { messages: messages(2, 1), left_out: 0 });
    expect(previews(log)).toEqual(["message 0", "message 1", "message 2"]);
    expect(log.leftOut).toBe(0);
    expect(NO_MESSAGES.messages).toEqual([]);
  });

  it("keeps the newest and counts the rest", () => {
    let log = addMessages(NO_MESSAGES, { messages: messages(0, CONSOLE_MESSAGES), left_out: 0 });
    log = addMessages(log, { messages: messages(CONSOLE_MESSAGES, 3), left_out: 0 });
    expect(log.messages).toHaveLength(CONSOLE_MESSAGES);
    expect(log.messages[0].preview).toBe("message 3");
    expect(log.leftOut).toBe(3);
  });

  it("starts over after a gap", () => {
    let log = addMessages(NO_MESSAGES, { messages: messages(0, 10), left_out: 0 });
    log = addMessages(log, { messages: messages(110, 2), left_out: 100 });
    expect(previews(log)).toEqual(["message 110", "message 111"]);
    expect(log.leftOut).toBe(110);
  });
});

describe("the rows a console draws", () => {
  it("draws the newest rows, and earlier ones when asked", () => {
    const count = CONSOLE_ROWS * 2 + 10;
    const log = addMessages(NO_MESSAGES, { messages: messages(0, count), left_out: 0 });
    render(show(log));
    expect(screen.getByText(/1,?010 messages/)).toBeTruthy();
    expect(rows()).toHaveLength(CONSOLE_ROWS);
    expect(rows()[0]).toBe(`message ${count - CONSOLE_ROWS}`);
    expect(rows().at(-1)).toBe(`message ${count - 1}`);
    fireEvent.click(screen.getByRole("button", { name: `Show ${CONSOLE_ROWS} earlier` }));
    fireEvent.click(screen.getByRole("button", { name: "Show 10 earlier" }));
    expect(rows()).toHaveLength(count);
    expect(screen.queryByRole("button", { name: /earlier/ })).toBeNull();
  });

  it("follows the end of the list only while it is in view", () => {
    const scrolled = vi.spyOn(Element.prototype, "scrollTo");
    let log = addMessages(NO_MESSAGES, { messages: messages(0, 1), left_out: 0 });
    const { rerender } = render(show(log));
    const add = () => {
      scrolled.mockClear();
      log = addMessages(log, { messages: messages(log.messages.length, 1), left_out: 0 });
      rerender(show(log));
      return scrolled.mock.calls.length;
    };
    expect(add()).toBe(1);
    const list = document.querySelector(".console-list")!;
    Object.defineProperty(list, "scrollHeight", { value: 1000, configurable: true });
    Object.defineProperty(list, "clientHeight", { value: 100, configurable: true });
    list.scrollTop = 200;
    fireEvent.scroll(list);
    expect(add()).toBe(0);
    list.scrollTop = 900;
    fireEvent.scroll(list);
    expect(add()).toBe(1);
    scrolled.mockRestore();
  });
});
