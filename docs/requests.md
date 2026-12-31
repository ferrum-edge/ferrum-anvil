# Request settings and dynamic variables

## Request settings

Every setting has a built-in default. A workspace, a folder and a request can
each override it: the request wins over its folder, an inner folder over an
outer one, and a folder over the workspace. In the app these are the
**Settings** tab of the workspace settings, of the folder settings and of the
request. A blank field or "inherit" leaves the value to the outer layer. The
redirect settings are inherited together: in a layer that sets **Redirects**, a
blank **Max redirects** becomes 10. Under
**Settings sources**, the request's **Effective request** tab lists every
setting a layer sets, with that layer. A setting that is not listed has its
default.

| Setting | Default | What it means |
|---|---|---|
| HTTP version | Auto | over `https`, HTTP/2 or HTTP/1.1 as TLS (ALPN) negotiates it; over `http`, HTTP/1.1 |
| IP family | System | the resolver's addresses, in its order |
| Decompress | on | asks for and decodes gzip, deflate, br and zstd bodies |
| Cookies | on | uses the workspace's cookie jar |
| Reuse connections | on | keeps connections open for later sends |
| DNS timeout | 5 s | the host name lookup |
| Connect timeout | 10 s | the TCP connection |
| TLS handshake timeout | 10 s | the TLS handshake |
| Request write timeout | 30 s | until the whole request is handed to the connection |
| Response headers timeout | 30 s | from the request sent to the response headers |
| Body idle timeout | 30 s | the longest gap between two parts of the response body |
| Total timeout | 120 s | one whole attempt; each followed redirect and each retry is a new attempt |
| Redirects | followed, at most 10 | to another origin, auth and credential headers are withheld, and a body known to hold a credential is not resent; one written into a JSON or XML body is not recognized, see [threat-model.md](threat-model.md#requests-and-redirects) |
| Automatic retries | off | only after a failure without a response, and only when the request never left or its method is idempotent |
| TLS profile | none | system trust, with certificate verification |
| Proxy | none | a direct connection |
| 0-RTT early data | off | see [protocols.md](protocols.md) |

Timeouts are in milliseconds in the app. `0` is a deadline that has already
passed, not "no deadline". The total timeout covers a whole MCP session, and it
does not end an interactive session that is open (WebSocket, SSE, gRPC, TCP or
UDP).

A redirect with status 303 (except after a `HEAD`), and one with status 301 or
302 after a `POST`, is followed with a `GET` without the body. When this changes
the method or drops a body that was not empty, `Expect` and the headers that
describe the body, such as `Content-Encoding` and `Content-Digest`, are not sent
with it. An empty `GET` that is answered with 303 keeps them. `Content-Type` is
not sent after a redirect without a body. Authentication that signs each request
can add a digest of the empty body.

A stored OAuth 2 access token is not reused when it expires within 30 seconds.
The next send refreshes it or requests a new one, and uses that whatever its
lifetime; a profile with a browser sign-in and no refresh token needs a new
sign-in. The **Refresh before expiry (s)** field of the auth settings changes the
30 seconds.

From the CLI, `anvil add` sets the redirect policy of the request it creates,
and `anvil send` overrides the HTTP version, connection reuse and early data
for one send; see [cli.md](cli.md).

### Values without a control

Neither the app nor the CLI has a control for these. They stay at their
defaults, unless an imported bundle or a restored backup carries other values:

| Setting | Default |
|---|---|
| Response header limit | 256 KiB |
| Request body limit | 512 MiB |
| Response size limits | see [performance.md](performance.md#response-size-limits) |
| DNS resolver | the operating system's |
| DNS overrides | none |
| Content type inferred from the body type | on |

## Dynamic variables

Anvil computes a name that starts with `$` when it prepares a request:

| Variable | Value |
|---|---|
| `{{$uuid}}`, `{{$randomUUID}}`, `{{$guid}}` | a random (version 4) UUID |
| `{{$timestamp}}` | the current time, in seconds since 1970 |
| `{{$timestampMs}}` | the current time, in milliseconds since 1970 |
| `{{$isoTimestamp}}` | the current time as RFC 3339 in UTC, with milliseconds |
| `{{$counter}}` | 1, 2, 3, … within one send; the next send, and each message of an MCP session, starts at 1 again |
| `{{$randomInt}}` | a whole number from 0 to 1000, both included |
| `{{$randomInt 1 6}}` | a whole number from the first argument to the second, both included |
| `{{$randomFrom red\|green\|blue}}` | one of the choices; empty choices are ignored, and at most the first 1,000 are used |

Each use is computed on its own: two `{{$uuid}}` in one request give two
values. Arguments are separated by spaces and are taken as written, so they
cannot contain another variable. In a choice, several spaces in a row become
one.

Another name, `$randomInt` with arguments that are not two whole numbers (signed,
64-bit) or with an empty range, and `$randomFrom` without a choice fail the send
(`local.unresolved_variable`), and the request is not sent. In the arguments of
an MCP tool call this happens after the session's first messages were sent, if
the request opens a session.

A load run draws `$randomInt` and `$randomFrom` from the plan's seed, so a
second run gives the same values for the same iteration. UUIDs and times are
never seeded.
