//! Terminal output that tolerates a closed pipe.
//!
//! The Rust runtime ignores `SIGPIPE`, so a write to a pipe whose reader has
//! gone (`anvil send … | head -1`, `| grep -q`, `| true`) fails with `EPIPE`,
//! and std's `println!` turns that into a panic (exit 101). The crate root
//! shadows `println!`, `print!`, `eprintln!` and `eprint!` with macros that
//! call these functions instead: a broken pipe only stops output to that
//! stream, and the command finishes and exits with its own status (#687).
//! Any other write error still panics, as std's macros do.
//!
//! `SIGPIPE` is not restored to its default action because the CLI also
//! writes to sockets and to the load worker's stdin, where a vanished peer
//! must stay an error the code handles, not a signal that kills the process.

use std::fmt;
use std::io::{self, Write};

/// Writes `args` to stdout, ignoring a closed pipe.
pub(crate) fn stdout(args: fmt::Arguments<'_>) {
    emit(&mut io::stdout().lock(), args, "stdout");
}

/// Writes `args` to stderr, ignoring a closed pipe.
pub(crate) fn stderr(args: fmt::Arguments<'_>) {
    emit(&mut io::stderr().lock(), args, "stderr");
}

/// Writes `bytes` to stdout, ignoring a closed pipe; other errors are returned.
pub(crate) fn stdout_bytes(bytes: &[u8]) -> io::Result<()> {
    ignore_broken_pipe(io::stdout().lock().write_all(bytes))
}

fn emit(w: &mut impl Write, args: fmt::Arguments<'_>, stream: &str) {
    if let Err(e) = ignore_broken_pipe(w.write_fmt(args)) {
        panic!("failed printing to {stream}: {e}");
    }
}

fn ignore_broken_pipe(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        r => r,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer whose reader has gone.
    struct Closed(io::ErrorKind);

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_broken_pipe_is_not_a_panic() {
        emit(&mut Closed(io::ErrorKind::BrokenPipe), format_args!("line {}\n", 1), "stdout");
        assert!(ignore_broken_pipe(Closed(io::ErrorKind::BrokenPipe).write_all(b"x")).is_ok());
    }

    #[test]
    #[should_panic(expected = "failed printing to stdout")]
    fn other_write_errors_still_panic() {
        emit(&mut Closed(io::ErrorKind::PermissionDenied), format_args!("line\n"), "stdout");
    }
}
