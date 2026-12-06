# Vendored crates

Each directory here is a fork of a crates.io crate. Anvil's published crates
(`ferrum-anvil-*`, docs/release.md "crates.io") must compile from crates.io
alone, and crates.io ignores `[patch]`, so every fork is a dependency in its
own right, published under a new name:

| Directory | Published as | Library name | Upstream |
| --- | --- | --- | --- |
| `tungstenite-0.30.0-deflate/` | `ferrum-anvil-tungstenite` 0.30.0 | `tungstenite` | tungstenite 0.30.0 |
| `tokio-tungstenite-0.30.0/` | `ferrum-anvil-tokio-tungstenite` 0.30.0 | `tokio_tungstenite` | tokio-tungstenite 0.30.0 |
| `h3-0.0.8-rfc9220/` | `ferrum-anvil-h3` 0.0.8 | `h3` | h3 0.0.8 |
| `h3-quinn-0.0.10-stop-sending/` | `ferrum-anvil-h3-quinn` 0.0.10 | `h3_quinn` | h3-quinn 0.0.10 |

The root `Cargo.toml` depends on each under its upstream key with `package =`,
an exact `version =` and `path =` (`h3 = { package = "ferrum-anvil-h3", ... }`),
so the source keeps `use h3::` and nothing in the graph uses the upstream
crates (check: `cargo tree --locked --target all -e all -i h3` finds no
package). Each fork's `Cargo.toml` carries one more patch,
`patches/<crate>-<version>-crates-io-manifest.patch`: the package name, the
`include` list (the registry's `.cargo_vcs_info.json` and `Cargo.toml.orig` are
reserved names and must not be packaged), description, documentation and
repository (`homepage` still names upstream), and, for the two that depend on
another fork, that dependency (`package =`, `path =`, exact `version =`). The
library name is upstream's, so no source file changes for the rename. Every
fork keeps its upstream license and license files.

The release workflow publishes the forks first, in the order of the table
(`.github/scripts/publish_crates.py --manifest ...`). A fork's published
version can never be replaced: a change to a fork's files needs a new version
in its `Cargo.toml` (and the exact `version =` in the root `Cargo.toml`), for
example a pre-release such as `0.0.8-ferrum.1`, never a build-metadata suffix
alone (crates.io ignores it).

`vendor/` stays excluded from the workspace, so the forks are not linted or
tested as Anvil code.

## `h3-0.0.8-rfc9220/`

`h3` 0.0.8 exactly as published on crates.io (checksum
`10872b55cfb02a821b69dc7cf8dc6a71d6af25eb9a79662bec4a9d016056b3be`, built from
hyperium/h3 `22c1aa3f44d1463cd7644c8f654fffc9a6da305c`), with four changes,
applied in this order:
`patches/h3-0.0.8-rfc9220-websocket.patch`,
`patches/h3-0.0.8-frame-limits.patch`,
`patches/h3-0.0.8-drain-before-connection-error.patch` and
`patches/h3-0.0.8-peek-buffered-trailers.patch`.

The first patch is the upstream commit
[`154ff8d`](https://github.com/hyperium/h3/commit/154ff8d4eb939cddf8136e45cfb757d7f9e55866)
("Add WebSocket :protocol extension per RFC 9220", hyperium/h3#236, merged
2026-01-04), backported to 0.0.8. It adds `Protocol::WEBSOCKET`, the
`:protocol = websocket` value of an RFC 9220 Extended CONNECT. The upstream
commit also touches a `CONNECT_IP` variant that 0.0.8 does not have; only the
WebSocket lines are applied.

The second patch bounds what a peer can make h3 buffer before a frame is
decoded. h3 0.0.8 keeps reading a frame other than DATA until all of the
payload its header declares has arrived, and only then decodes it, so a
HEADERS frame that declares gigabytes is buffered as it arrives, whatever
`max_field_section_size` says (that limit applies to the decoded section,
after the whole frame is in memory). With the patch the frame decoder
checks the declared length as soon as the frame header is in:

* A request stream accepts frames other than DATA up to the connection's
  `max_field_section_size` (client and server alike; the library default is
  still unlimited). A larger HEADERS frame fails that stream with
  `StreamError::HeaderTooBig`, as a decoded section over the limit does, and
  the client stops the stream with `H3_REQUEST_CANCELLED`; any other known
  frame over it is a connection error (`H3_EXCESSIVE_LOAD`).
* Other streams with frames (the control and push streams) accept at most
  64 KiB (`frame::DEFAULT_MAX_FRAME_PAYLOAD`); more is a connection error
  (`H3_EXCESSIVE_LOAD`).
* An unknown frame type over the bound is skipped as it arrives, never
  buffered (RFC 9114 §7.2.8 says to ignore it; a truncated one at the end of
  the stream is still `H3_FRAME_ERROR`).

It adds `FrameStream::with_max_payload` and the `FrameStreamError::TooLarge`
variant. It is Anvil's own change, not a backport; check upstream for an
equivalent bound before bumping `h3`. Anvil sets the limit from
`max_response_header_bytes` on every HTTP/3 connection it opens. The patch
is tested as Anvil code, against a raw HTTP/3 origin
(`crates/anvil-fixtures/src/h3raw.rs`,
`crates/anvil-transport/tests/h3_response_limits.rs`).

The third and fourth patches are ferrum-edge's patches 001 and 003
(`docs/upstream-h3-patches/` in ferrum-edge; 001 is hyperium/h3#339, 003 is
not filed upstream), ported onto this tree. Both are bugs of h3 as an HTTP/3
client, which is Anvil's only role:

* **Drain buffered bytes before a connection error** (001). h3 0.0.8 polls
  QUIC before it decodes what it already holds, so a connection close (for
  example `H3_NO_ERROR` from a server that closes without ending the stream)
  read while whole frames or body bytes are buffered was returned at once,
  and the response's last bytes were lost. Now a connection error is held on
  the `FrameStream` until the buffered frames and body are delivered, then
  surfaces exactly once, without polling QUIC again; a close that truncates a
  DATA frame surfaces as the connection error, not `UnexpectedEnd`. Any other
  error, a peer stream reset above all, still surfaces at once: quinn reports
  a reset only once, and a reset that cut a DATA frame must not become a
  connection-level `H3_FRAME_ERROR`. The tests are Edge's, in `src/frame.rs`;
  `src/tests/mod.rs` now points at `../h3-quinn-0.0.10-stop-sending` (upstream
  points at the h3 repository's `h3-quinn/`) so the crate's own tests build
  here, and CI runs the frame-stream ones (`ci.yml`, "Vendored h3 frame-stream
  regressions"). `src/tests/connection.rs` and `src/tests/request.rs` import
  `ConnectionState` from `crate::shared_state` instead of the crate root:
  the root re-exports it only with the
  `i-implement-a-third-party-backend-and-opt-into-breaking-changes` feature,
  which upstream's workspace turns on through its `h3-datagram`
  dev-dependency (a path dependency the published manifest drops), so the
  tests did not build here without it.
* **Peek buffered trailers before FIN** (003). `recv_trailers` returns the
  trailers only at the end of the stream, so it can refuse a known frame
  after them. `RequestStream::peek_recv_trailers` (client side) decodes the
  trailers h3 already holds without consuming them. Anvil reads them when its
  deadline or a cancel ends that wait (`crates/anvil-transport/src/h3.rs`),
  and the gRPC adapter passes them on as soon as they are buffered
  (`grpc.rs`), so a server whose FIN is late still has its trailers and
  status recorded (`h3_response_limits.rs`, `sessions_streams.rs`).

No other file differs from the published crate.

The workspace depends on it as `ferrum-anvil-h3` (see the top of this file),
and so does the `h3-quinn` fork. The license is upstream's MIT license
(`h3-0.0.8-rfc9220/LICENSE`).

**Retire it** when an `h3` release after 0.0.8 includes `Protocol::WEBSOCKET`,
bounds a frame's declared length before buffering it, delivers buffered
bytes before a connection error (hyperium/h3#339) and can return buffered
trailers before FIN: point the `h3` (and `h3-quinn`) dependencies in
`Cargo.toml` back at the crates.io release (drop `package =` and `path =`),
delete this directory and the patches, drop the fork from the release
workflow's `crates-io` job, remove the CI step,
and regenerate `THIRD_PARTY_LICENSES.md`. Until a release has all four,
re-vendor it with the patches it still needs instead. ferrum-edge carries
the same h3 fixes in its own vendored copy (`vendor/h3-0.0.8-ferrum-patched`),
so check its patch list too on each bump.

To check the vendored copy against crates.io:

```bash
cargo download h3@0.0.8   # or unpack ~/.cargo/registry/src/*/h3-0.0.8
patch -d <unpacked h3-0.0.8> -p1 < vendor/patches/h3-0.0.8-rfc9220-websocket.patch
patch -d <unpacked h3-0.0.8> -p1 < vendor/patches/h3-0.0.8-frame-limits.patch
patch -d <unpacked h3-0.0.8> -p1 < vendor/patches/h3-0.0.8-drain-before-connection-error.patch
patch -d <unpacked h3-0.0.8> -p1 < vendor/patches/h3-0.0.8-peek-buffered-trailers.patch
patch -d <unpacked h3-0.0.8> -p1 < vendor/patches/h3-0.0.8-crates-io-manifest.patch
diff -ru <unpacked h3-0.0.8> vendor/h3-0.0.8-rfc9220   # only Cargo.lock (and .cargo-ok) differ
```

## `h3-quinn-0.0.10-stop-sending/`

`h3-quinn` 0.0.10 exactly as published on crates.io (checksum
`8b2e732c8d91a74731663ac8479ab505042fbf547b9a207213ab7fbcbfc4f8b4`, built
from hyperium/h3 `2dc3412bdf6083451920d5bfd7a9484d054c1859`), without the
published `Cargo.lock`, and with one change:
`patches/h3-quinn-0.0.10-stop-sending.patch`, confined to `RecvStream` in
`src/lib.rs`.

`RecvStream::poll_data` moves the `quinn::RecvStream` into the read future
while a read is outstanding, and 0.0.10's `stop_sending` and `recv_id` then
`unwrap()` the empty slot and panic. That is the ordinary cancel path: a
request waiting for response data is canceled (a deadline, the user, a local
failure), and Anvil stops the response half with `H3_REQUEST_CANCELLED`. The
patch:

* `stop_sending` with no read outstanding stops the stream at once, as
  before. With one outstanding, it hands the code to the read future and polls
  it once with a no-op waker; the future sees the code before polling quinn,
  drops the unfinished read (no data is consumed), stops the stream with that
  code, and returns the stream. The requested code goes on the wire straight
  away.
* `recv_id` returns the ID captured when the stream was created.

Upstream fixed the panics after 0.0.10 (hyperium/h3#331 for `stop_sending`,
#357 for `recv_id`), but that `stop_sending` only records the code and applies
it when the outstanding read completes. After a cancel the peer may never
send again, so the stream is dropped first and quinn stops it with code 0,
which is not an HTTP/3 error code (hyperium/h3#361, open). Anvil reports the
code it sends, so the patch applies it immediately instead.

The workspace depends on it as `ferrum-anvil-h3-quinn`, and it depends on
`ferrum-anvil-h3`. Its published manifest drops upstream's optional
`datagram` feature: `h3-datagram` needs upstream `h3`, whose types differ from
the fork's, so the feature could not build (`src/datagram.rs` stays compiled
out; the manifest declares the `cfg` so it raises no warning). The license
is upstream's MIT license (`h3-quinn-0.0.10-stop-sending/LICENSE`).

**Retire it** when an `h3-quinn` release applies `stop_sending` while a read is
outstanding (hyperium/h3#361): point the `h3-quinn` dependency in `Cargo.toml`
back at the crates.io release, delete this directory and the patches, drop
the fork from the release workflow's `crates-io` job, and regenerate
`THIRD_PARTY_LICENSES.md`. That depends on the `h3` vendor above: each
`h3-quinn` release so far has required the `h3` released with it, so the fixed
`h3-quinn` will most likely need an `h3` newer than 0.0.8. Retire the `h3`
vendor first (or re-vendor that `h3` with the RFC 9220 patch), then this one.

To check the vendored copy against crates.io:

```bash
cargo download h3-quinn@0.0.10   # or unpack ~/.cargo/registry/src/*/h3-quinn-0.0.10
patch -d <unpacked h3-quinn-0.0.10> -p1 < vendor/patches/h3-quinn-0.0.10-stop-sending.patch
patch -d <unpacked h3-quinn-0.0.10> -p1 < vendor/patches/h3-quinn-0.0.10-crates-io-manifest.patch
diff -r <unpacked h3-quinn-0.0.10> vendor/h3-quinn-0.0.10-stop-sending   # only Cargo.lock (and .cargo-ok) differ
```

## `tungstenite-0.30.0-deflate/`

`tungstenite` 0.30.0 exactly as published on crates.io (checksum
`e48ac77174b19c110a50ab2128b24215ac9cb40e0e12e093fb602d175c569d22`, built
from snapview/tungstenite-rs `7f4aeaf0944992c5664c8fb8e0d54577c7e18020`),
without the published `Cargo.lock` and the registry's `.cargo-ok` marker, and
with one change: `patches/tungstenite-0.30.0-permessage-deflate.patch`. It
adds an RFC 7692 `permessage-deflate` codec behind a new, off-by-default
`deflate` feature (about 830 added lines):

* `src/protocol/deflate.rs` (new): the per-message codec for parameters that
  were already negotiated (`DeflateConfig`: compress or not, the compressor's
  window, the peer's agreed window, context takeover each way). Outgoing Text/Binary messages are
  compressed with a sync flush and the `0x00 0x00 0xff 0xff` tail removed;
  an empty message becomes the single `0x00` octet (§7.2.3.6). Incoming
  compressed messages are inflated fragment by fragment with the tail
  appended; `max_message_size` limits the *decompressed* size, and inflation
  stops as soon as it is passed. A BFINAL block ends the stream for that
  message. When the peer agreed to a window smaller than 2^15
  (`decompress_window_bits` 8–14), a streaming RFC 1951 bitstream validator
  checks every back-reference distance against `2^decompress_window_bits`
  alongside batched `zlib-rs` inflation, so data referring further back fails
  as an invalid compressed message.
* `src/protocol/mod.rs`: `WebSocketConfig::deflate` (default `None`); RSV1 is
  accepted only on the first frame of a data message when a codec is
  configured, as RFC 7692 §6 requires (RSV1 on a control or continuation
  frame is still `NonZeroReservedBits`).
* `src/error.rs`: `ProtocolError::CompressedMessageNotNegotiated` (RSV1 on a
  data message without a codec; before, `NonZeroReservedBits`),
  `ProtocolError::InvalidCompressedMessage` and
  `CapacityError::DecompressedMessageTooLong`, so the adapter can attribute
  each case exactly.
* `Cargo.toml` (and `Cargo.toml.orig`): the `deflate` feature and an optional
  `flate2` dependency with its `zlib-rs` backend.

Negotiation (the offer and the validation of the server's answer) is not in
tungstenite: Anvil does its own handshakes for all three bootstraps, and it
lives in `crates/anvil-transport/src/ws_deflate.rs`. Without the feature, or
with `deflate: None`, tungstenite behaves as published except for the new
error variant above.

**Why vendor, and why this patch.** No tungstenite release has
permessage-deflate, and nothing is merged upstream to backport:
snapview/tungstenite-rs#426 ("Add permessage-deflate support, again", open
since 2024-05) and #561 ("Opt-in permessage-deflate support", open since
2026-08, about 1,100 lines of production code and 1,900 of tests) are open,
and earlier attempts (#144, #235, #328) were closed unmerged. Taking
either open PR would vendor unreviewed code several times this size, with
its own negotiation that Anvil's handshakes do not use. Switching WebSocket
crates would rewrite the session adapter and its evidence for all three
bootstraps. The codec here is small, and it is tested as Anvil code: the RFC
7692 §7.2.3 examples and codec edge cases
(`crates/anvil-transport/tests/ws_deflate_codec.rs`), real sockets against an
independent fixture peer (`crates/anvil-engine/tests/ws_deflate.rs`), and an
interop run against Python `websockets`
(`crates/anvil-engine/tests/ws_deflate_interop.rs`).

**Why `zlib-rs`.** It is the pure-Rust zlib that `flate2` already uses in
this workspace (the `zip` dependency enables it, and feature unification
makes it the backend of every `flate2` user). flate2's `miniz_oxide` backend
cannot limit the LZ77 window, so it could not honour a server's
`client_max_window_bits`. zlib cannot compress within a 2^8 window either;
for that answer Anvil sends its messages uncompressed (RSV1 clear), which
RFC 7692 §6 allows.

The workspace depends on it as `ferrum-anvil-tungstenite`, directly (turning
the feature on) and through the `tokio-tungstenite` fork below. The license is upstream's MIT OR Apache-2.0
(`LICENSE-MIT`, `LICENSE-APACHE`).

**Retire it** when a tungstenite release ships permessage-deflate: bump
`tungstenite`/`tokio-tungstenite`, map the adapter's use of `DeflateConfig`,
the three error variants and the RSV1 rules onto the upstream API (keeping
the negotiation in `ws_deflate.rs`, or moving to upstream's if it validates
answers as strictly), point both dependencies back at crates.io, delete this
directory, `tokio-tungstenite-0.30.0/` and their patches, drop both forks from
the release workflow's `crates-io` job, and regenerate `THIRD_PARTY_LICENSES.md`.

To check the vendored copy against crates.io:

```bash
cargo download tungstenite@0.30.0   # or unpack ~/.cargo/registry/src/*/tungstenite-0.30.0
patch -d <unpacked tungstenite-0.30.0> -p1 < vendor/patches/tungstenite-0.30.0-permessage-deflate.patch
patch -d <unpacked tungstenite-0.30.0> -p1 < vendor/patches/tungstenite-0.30.0-crates-io-manifest.patch
diff -r <unpacked tungstenite-0.30.0> vendor/tungstenite-0.30.0-deflate   # only Cargo.lock and .cargo-ok differ
```

## `tokio-tungstenite-0.30.0/`

`tokio-tungstenite` 0.30.0 exactly as published on crates.io (checksum
`17a073bfed563fa236697a068031408a93cd9522e08abf9933ead3e73411bd71`, built
from snapview/tokio-tungstenite per its `.cargo_vcs_info.json`), without the
published `Cargo.lock`, and with one change:
`patches/tokio-tungstenite-0.30.0-crates-io-manifest.patch`. No source file
differs. It exists only because the published tokio-tungstenite depends on
crates.io's `tungstenite`, which lacks the permessage-deflate codec above;
the fork depends on `ferrum-anvil-tungstenite` (`=0.30.0`) instead, so the
whole graph has one tungstenite. Before, `[patch.crates-io]` did the same for
the workspace, but crates.io ignores `[patch]`. The license is upstream's MIT
license (`LICENSE`).

**Retire it** with the tungstenite fork above, or earlier if a
tokio-tungstenite release can be built on the forked tungstenite some other
way.

To check the vendored copy against crates.io:

```bash
cargo download tokio-tungstenite@0.30.0   # or unpack ~/.cargo/registry/src/*/tokio-tungstenite-0.30.0
patch -d <unpacked tokio-tungstenite-0.30.0> -p1 < vendor/patches/tokio-tungstenite-0.30.0-crates-io-manifest.patch
diff -r <unpacked tokio-tungstenite-0.30.0> vendor/tokio-tungstenite-0.30.0   # only Cargo.lock and .cargo-ok differ
```
