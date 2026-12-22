// Live console for an interactive session. Received content is shown as
// inert text (or hex) only.
import { memo, useEffect, useRef, useState } from "react";
import type { SessionCommand, SessionMessages, StreamMessage } from "./api";
import { Icon } from "./icons";
import { fmtBytes, fmtUs } from "./ui";

const WHITESPACE = /\s+/g;

/** What a console holds: the newest messages, without a gap, and how many of the session's came before them. */
export interface SessionLog {
  messages: StreamMessage[];
  leftOut: number;
}
export const NO_MESSAGES: SessionLog = { messages: [], leftOut: 0 };
/** Messages a console holds; the backend holds as many for the next batch (`MAX_HELD_MESSAGES`). */
export const CONSOLE_MESSAGES = 5000;
/** Rows it draws at first, and more each time earlier ones are asked for. */
export const CONSOLE_ROWS = 500;

/** `log` after a batch. Messages left out just before the batch leave a gap, so the log starts over there. */
export function addMessages(log: SessionLog, batch: Pick<SessionMessages, "messages" | "left_out">): SessionLog {
  const all = batch.left_out > 0 ? batch.messages : [...log.messages, ...batch.messages];
  const messages = all.slice(-CONSOLE_MESSAGES);
  const total = log.leftOut + log.messages.length + batch.left_out + batch.messages.length;
  return { messages, leftOut: total - messages.length };
}

const Row = memo(function Row({ m }: { m: StreamMessage }) {
  return (
    <div className="console-row">
      <span className="faint">{fmtUs(m.offset_us)}</span>
      <span className={`dir ${m.direction}`} title={m.direction}>
        {m.direction === "sent" ? "→" : "←"}
      </span>
      <span className="faint">
        {m.kind}
        {m.event_type ? `·${m.event_type}` : ""} {fmtBytes(m.size)}
      </span>
      <span className="payload">
        {m.preview}
        {m.preview_truncated ? " …" : ""}
      </span>
    </div>
  );
});

export function SessionConsole(props: {
  protocol: string;
  messages: StreamMessage[];
  /** Messages of the session before the first of `messages`. */
  leftOut: number;
  onSend: (c: SessionCommand) => Promise<void>;
  onCancel: () => void;
}) {
  const [text, setText] = useState("");
  const [hex, setHex] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [code, setCode] = useState(1000);
  const [rows, setRows] = useState(CONSOLE_ROWS);
  const total = props.leftOut + props.messages.length;
  const first = Math.max(0, props.messages.length - rows);
  // New messages scroll the list on only while its end is in view.
  const atEnd = useRef(true);
  const listRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (atEnd.current) listRef.current?.scrollTo({ top: listRef.current.scrollHeight });
  }, [total]);
  const receiveOnly = props.protocol === "sse";
  const run = async (c: SessionCommand) => {
    setErr(null);
    try {
      await props.onSend(c);
    } catch (e) {
      setErr(String((e as Error).message));
    }
  };
  const send = async () => {
    if (!text) return;
    await run(hex ? { command: "send_binary_hex", hex: text.replace(WHITESPACE, "") } : { command: "send_text", text });
    setText("");
  };
  return (
    <div className="resp session">
      <div className="resp-head">
        <span className="badge ok">
          <span className="live-dot" />
          connected
        </span>
        <span className="muted small-text">
          {props.protocol.replace("_", " ")} session · {total.toLocaleString()} messages
        </span>
        <span className="spacer" />
        <div className="row">
          {props.protocol === "web_socket" && (
            <button className="btn small" onClick={() => void run({ command: "ping" })}>
              Ping
            </button>
          )}
          {(props.protocol === "tcp" || props.protocol === "grpc") && (
            <button className="btn small" title="Stop sending but keep reading" onClick={() => void run({ command: "half_close" })}>
              Half-close
            </button>
          )}
          {props.protocol === "web_socket" && (
            <input className="field mono tiny small-field" aria-label="Close code" title="Close code" value={code} onChange={(e) => setCode(Number(e.target.value) || 1000)} />
          )}
          <button className="btn small" onClick={() => void run({ command: "close", code, reason: "" })}>
            Close
          </button>
          <button className="btn small danger" title="Abort without a close handshake" onClick={props.onCancel}>
            <Icon name="x" size={13} />
            Abort
          </button>
        </div>
      </div>
      <div
        className="pane console-list"
        ref={listRef}
        onScroll={(e) => {
          const { scrollHeight, scrollTop, clientHeight } = e.currentTarget;
          atEnd.current = scrollHeight - scrollTop - clientHeight < 40;
        }}
      >
        {total === 0 && <div className="faint">Waiting for messages…</div>}
        {props.leftOut > 0 && <div className="faint">{props.leftOut.toLocaleString()} earlier messages left out: this list keeps the newest.</div>}
        {first > 0 && (
          <button className="btn small" onClick={() => setRows((n) => n + CONSOLE_ROWS)}>
            Show {Math.min(first, CONSOLE_ROWS)} earlier
          </button>
        )}
        {props.messages.slice(first).map((m, i) => (
          <Row key={props.leftOut + first + i} m={m} />
        ))}
      </div>
      {!receiveOnly && (
        <form
          className="console-send"
          onSubmit={(e) => {
            e.preventDefault();
            void send();
          }}
        >
          <input className="field mono grow" aria-label="Message" placeholder={hex ? "hex bytes, e.g. 48 65 6c 6c 6f" : "message text"} value={text} onChange={(e) => setText(e.target.value)} />
          <label className="check">
            <input type="checkbox" checked={hex} onChange={(e) => setHex(e.target.checked)} />
            hex
          </label>
          <button className="btn primary" type="submit" disabled={!text}>
            <Icon name="send" size={14} />
            Send
          </button>
        </form>
      )}
      {err && <div className="bad-box console-err">{err}</div>}
    </div>
  );
}
