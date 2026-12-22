//! The messages of an interactive session on their way to the webview.
//!
//! An event to the webview goes onto a queue that has no limit and does not
//! wait, and a peer can send messages faster than the webview shows them. So
//! they wait here instead, the newest [`MAX_HELD_MESSAGES`] and at most
//! [`MAX_HELD_BYTES`] of them, and go out in batches: the next one only after
//! the webview confirmed the last (`cmd_sessions::session_messages_shown`)
//! and [`BATCH_PAUSE`] after that. At most one batch per session is then in
//! the webview's queue, and the window has time for the user between two.
//!
//! What does not fit is counted and missing from the live view only: the
//! session goes on, and its totals and recorded transcript do not depend on
//! the webview.

use anvil_domain::execution::StreamMessage;
use parking_lot::Mutex;
use serde::Serialize;
use std::collections::VecDeque;
use std::time::Duration;
use tokio::sync::Notify;

/// Messages that wait for the webview. Its console shows as many
/// (`CONSOLE_MESSAGES` in `SessionConsole.tsx`).
pub const MAX_HELD_MESSAGES: usize = 5_000;
/// Bytes of text in the messages that wait. One message holds about 2.5 KiB
/// at most (see `anvil_transport::session::Transcript`).
pub const MAX_HELD_BYTES: usize = 4 * 1024 * 1024;
/// How long the window is left alone after it has shown a batch.
pub const BATCH_PAUSE: Duration = Duration::from_millis(50);

/// The `session-messages` event.
#[derive(Serialize, Clone, Debug)]
pub struct SessionMessages {
    pub execution_id: String,
    /// The attempt the session was opened with, as in every session event.
    pub attempt_id: String,
    /// What the webview confirms once it has shown the batch.
    pub batch: u64,
    pub messages: Vec<StreamMessage>,
    /// Messages between the previous batch and this one that were left out.
    pub left_out: u64,
}

/// Messages taken off a [`MessageQueue`].
#[derive(Debug)]
pub struct Batch {
    pub number: u64,
    pub messages: Vec<StreamMessage>,
    pub left_out: u64,
}

#[derive(Default)]
struct Held {
    messages: VecDeque<StreamMessage>,
    bytes: usize,
    left_out: u64,
    /// The last batch taken, and whether the webview has yet to confirm it.
    batch: u64,
    unconfirmed: bool,
}

/// One session's messages for the webview. Any thread adds; one task takes.
#[derive(Default)]
pub struct MessageQueue {
    held: Mutex<Held>,
    changed: Notify,
}

fn text_bytes(m: &StreamMessage) -> usize {
    let len = |s: &Option<String>| s.as_ref().map_or(0, String::len);
    m.kind.len() + m.preview.len() + len(&m.event_id) + len(&m.event_type)
}

impl MessageQueue {
    /// Add the session's next message; the oldest ones that no longer fit are
    /// left out. Never waits, so a webview that does not answer never holds
    /// up the session.
    pub fn push(&self, message: StreamMessage) {
        let mut held = self.held.lock();
        held.bytes += text_bytes(&message);
        held.messages.push_back(message);
        while held.messages.len() > MAX_HELD_MESSAGES || (held.bytes > MAX_HELD_BYTES && held.messages.len() > 1) {
            let Some(oldest) = held.messages.pop_front() else { break };
            held.bytes -= text_bytes(&oldest);
            held.left_out += 1;
        }
        drop(held);
        self.changed.notify_one();
    }

    /// Wait until [`MessageQueue::take`] has a batch.
    pub async fn ready(&self) {
        self.until(|held| !held.unconfirmed && !held.messages.is_empty()).await
    }

    /// Wait until the webview has confirmed the last batch taken.
    pub async fn confirmed(&self) {
        self.until(|held| !held.unconfirmed).await
    }

    async fn until(&self, done: impl Fn(&Held) -> bool) {
        // A change between the check and the wait leaves a permit behind.
        while !done(&self.held.lock()) {
            self.changed.notified().await;
        }
    }

    /// Everything held, as the next batch; `None` when nothing is, or while
    /// the last batch is unconfirmed.
    pub fn take(&self) -> Option<Batch> {
        let mut held = self.held.lock();
        if held.unconfirmed || held.messages.is_empty() {
            return None;
        }
        held.unconfirmed = true;
        held.batch += 1;
        held.bytes = 0;
        Some(Batch {
            number: held.batch,
            messages: std::mem::take(&mut held.messages).into(),
            left_out: std::mem::take(&mut held.left_out),
        })
    }

    /// The webview has shown batch `number`. Any other number than the last
    /// batch's says nothing.
    pub fn confirm(&self, number: u64) {
        let mut held = self.held.lock();
        if held.batch != number || !held.unconfirmed {
            return;
        }
        held.unconfirmed = false;
        drop(held);
        self.changed.notify_one();
    }

    /// The messages held and those left out since the last batch.
    #[cfg(test)]
    pub fn waiting(&self) -> (usize, u64) {
        let held = self.held.lock();
        (held.messages.len(), held.left_out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_domain::execution::Direction;

    fn message(offset_us: u64, preview: &str) -> StreamMessage {
        StreamMessage {
            direction: Direction::Received,
            offset_us,
            kind: "text".into(),
            size: preview.len() as u64,
            preview: preview.into(),
            preview_is_hex: false,
            preview_truncated: false,
            event_id: None,
            event_type: None,
        }
    }

    fn offsets(batch: &Batch) -> Vec<u64> {
        batch.messages.iter().map(|m| m.offset_us).collect()
    }

    #[test]
    fn the_newest_messages_are_held_and_the_rest_counted() {
        let queue = MessageQueue::default();
        let total = MAX_HELD_MESSAGES as u64 * 3 + 7;
        for i in 0..total {
            queue.push(message(i, ""));
        }
        assert_eq!(queue.waiting(), (MAX_HELD_MESSAGES, total - MAX_HELD_MESSAGES as u64));
        let batch = queue.take().unwrap();
        assert_eq!(offsets(&batch), (total - MAX_HELD_MESSAGES as u64..total).collect::<Vec<_>>());
        assert_eq!(batch.left_out, total - MAX_HELD_MESSAGES as u64);
        assert_eq!(queue.waiting(), (0, 0), "each message is in one batch or counted once");
    }

    #[test]
    fn long_messages_are_held_up_to_a_size() {
        let queue = MessageQueue::default();
        let preview = "x".repeat(2_048);
        let count = MAX_HELD_MESSAGES as u64 - 1;
        for i in 0..count {
            queue.push(message(i, &preview));
        }
        let batch = queue.take().unwrap();
        let bytes: usize = batch.messages.iter().map(text_bytes).sum();
        assert!(bytes <= MAX_HELD_BYTES && bytes > MAX_HELD_BYTES - 2 * preview.len(), "{bytes}");
        assert_eq!(batch.left_out + batch.messages.len() as u64, count);
        assert_eq!(batch.messages.last().unwrap().offset_us, count - 1);

        // A message longer than that alone is still shown.
        queue.confirm(batch.number);
        queue.push(message(1, "short"));
        queue.push(message(2, &"y".repeat(MAX_HELD_BYTES + 1)));
        let batch = queue.take().unwrap();
        assert_eq!((offsets(&batch), batch.left_out), (vec![2], 1));
    }

    #[tokio::test]
    async fn a_batch_waits_for_the_last_one_to_be_confirmed() {
        let queue = MessageQueue::default();
        assert!(queue.take().is_none(), "nothing to send");
        queue.push(message(1, "a"));
        queue.ready().await;
        let first = queue.take().unwrap();
        assert_eq!((first.number, offsets(&first), first.left_out), (1, vec![1], 0));

        queue.push(message(2, "b"));
        queue.push(message(3, "c"));
        assert!(queue.take().is_none());
        queue.confirm(first.number + 1);
        assert!(queue.take().is_none(), "a batch that was not sent confirms nothing");
        let pause = Duration::from_millis(20);
        assert!(tokio::time::timeout(pause, queue.ready()).await.is_err());
        assert!(tokio::time::timeout(pause, queue.confirmed()).await.is_err());

        tokio::join!(queue.confirmed(), async { queue.confirm(first.number) });
        queue.ready().await;
        let second = queue.take().unwrap();
        assert_eq!((second.number, offsets(&second), second.left_out), (2, vec![2, 3], 0));
        queue.confirm(first.number);
        queue.push(message(4, "d"));
        assert!(queue.take().is_none(), "an earlier batch confirmed again confirms nothing");
    }
}
