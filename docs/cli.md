# CLI reference

`anvil` runs the same engine as the desktop app, on the same local profiles.
`anvil --help` and `anvil <command> --help` list every option. This page covers
the options all commands share, the exit codes, and the commands that have no
page of their own. The others are described with their topic:

| Commands | Where |
|---|---|
| `run`, `scenario` | [runner.md](runner.md#application-and-cli) |
| `load` | [load.md](load.md) |
| `import-spec`, `reimport-spec`, `env` | [import.md](import.md), and [below](#importing-a-spec-or-collection) |
| `lint-spec`, `spec-drift` | [contract.md](contract.md) |
| `export`, `import`, `profile rotate-key`, `storage-cleanup` | [storage-and-recovery.md](storage-and-recovery.md) |

## Options for every command

| Option | Environment variable | Meaning |
|---|---|---|
| `--data-dir DIR` | `ANVIL_DATA_DIR` | the data directory (default: the platform's application-data directory) |
| `--profile PROFILE` | `ANVIL_PROFILE` | the profile, by its id or by a name no other profile has (default: the first one) |
| `--passphrase-stdin` | | reads the profile passphrase from the first line of stdin |
| | `ANVIL_PASSPHRASE` | the profile passphrase, without `--passphrase-stdin`; other processes of the same user can see it |
| | `ANVIL_LOG` | how much is logged to stderr, see [storage-and-recovery.md](storage-and-recovery.md) |

A profile in the OS credential store needs no passphrase.
`anvil profile create NAME` creates a passphrase profile and prints its
recovery key once. `anvil profile create NAME --keychain` keeps the data key in
the OS credential store instead.

## Exit codes

| Command | 0 | 1 | 2 |
|---|---|---|---|
| `send` | the request completed, and no assertion failed | the request was not sent or did not complete, or the application reported a failure | an assertion failed |
| `run` | every step passed | a step failed or was not sent, or the run was canceled or aborted | a step failed an assertion (and assertions are counted) |
| `load run` | every unit passed | see [load.md](load.md) | see [load.md](load.md) |
| `workload probe` | every call returned OK and every JWT-SVID check passed | | the endpoint cannot be used, or a call or check failed |
| `lint-spec`, `spec-drift` | no finding reaches `--fail-on` | | a finding reaches `--fail-on` |

Every command exits with `3` when it cannot do its work, for example after a
usage error, with a locked profile or for a request that does not exist. A
request that is found but cannot be prepared (it has an unresolved variable,
say) was not sent: that is `1`. `lint-spec` and `spec-drift` also exit with `3`,
whatever they found, when they could not check everything and
`--allow-incomplete` is not given. The other commands exit with `0` or `3`. When
an assertion failed and the request failed as well, `2` wins.

## Saving and sending requests

```
anvil add <workspace> <name> --url URL [--method GET] [--folder Orders/Refunds]
          [-H 'Name: value']... [--json TEXT]
          [--no-follow-redirects | --max-redirects N] [MCP options]
anvil send <request> [--workspace W] [--env E] [send options]
anvil send --url URL [-X GET] [-H 'Name: value']... [--data TEXT] [MCP options] [send options]
```

`anvil add` creates missing folders and prints the id of the new request.
`<request>` is an id, a name or `Folder/Path/Name`. Without `--workspace`,
`send` uses the first workspace. `--method` (`-X`), `--header` (`-H`) and
`--data` describe an ad-hoc `--url` request; a saved request is sent as it is
saved, and they do not change it.

| Send option | Meaning |
|---|---|
| `--http-version` | `auto`, `http1`, `http2`, `h2c`, `http3` or `http3-fallback`, instead of the saved setting |
| `--no-keepalive` | does not reuse a pooled connection |
| `--early-data`, `--early-data-method METHOD` | allows 0-RTT early data, and adds `PUT`, `DELETE` or `TRACE` to the methods that may use it |
| `--send-anyway` | sends a body that fails the syntax check; GraphQL variables that are not valid JSON are left out, and ones that are not a JSON object still stop the send |
| `--no-history` | does not record the send in history |
| `--json` | prints the whole execution record as JSON |
| `--trust-ferrum HOST` | trusts the host as a Ferrum gateway, for this send only |
| `--save-trust` | with `--trust-ferrum`: saves that trust in the workspace after the send, if the send was not canceled, its record shows that the request went (or may have gone) to that host, and no saved gateway covers the host on every port |

[requests.md](requests.md) lists the default timeouts and the other settings of
a request.

### MCP requests

These options of `add`, and of `send` with `--url`, make the request an MCP
request to that URL. Its method is then `POST`. `send` refuses the first three
with a saved request.

| Option | Meaning |
|---|---|
| `--mcp-list-tools` | lists the endpoint's tools (`tools/list`) |
| `--mcp-call TOOL` | calls a tool (`tools/call`); not together with `--mcp-list-tools` |
| `--mcp-args JSON` | the arguments of that call, a JSON object (default `{}`); variables are allowed |
| `--mcp-version VERSION` | the protocol version to offer; ignored without one of the first two |

```bash
anvil send --url "$MCP_URL" --mcp-list-tools
anvil send --url "$MCP_URL" --mcp-call echo --mcp-args '{"text":"hello"}'

anvil add Demo Tools --url "$MCP_URL" --mcp-list-tools   # save it
anvil mcp-discover Tools --workspace Demo                # save one request per tool
```

See [MCP tool discovery](import.md#mcp-tool-discovery) for what
`mcp-discover` saves.

## Importing a spec or collection

```
anvil import-spec (<workspace> | --new-workspace) --file FILE [options]
```

`--file -` reads stdin. A source can have at most 32 MiB.

| Option | Meaning |
|---|---|
| `--bodies sample` | fills bodies from examples, defaults and generated values (the default) |
| `--bodies blank` | fills bodies with empty strings, zeros and `false`; an array is empty unless its schema requires items (see [import.md](import.md#openapi-and-swagger)) |
| `--group-by tags` | one folder per first tag (the default) |
| `--group-by paths` | one folder per first path segment |
| `--include-optional` | enables optional parameters, and fills optional body members and XML elements |
| `--include-credentials` | keeps literal credentials found in HAR, cURL, Postman and Insomnia input |
| `--server N` | picks a server of an OpenAPI source (or a scheme of a Swagger one), counted from 0 (the default); in a new workspace its environment is the active one |
| `--dry-run` | prints the preview report and stops |

Without `--include-credentials`, the literal credentials that the import
recognizes in these four formats become `{{placeholder}}` variables that you
fill in; a user name and password in the URL of an OAuth endpoint are removed.
An XML, SOAP or other text body is imported as it is, and reported. With the
option, the values are stored in the workspace and marked sensitive, except
inside a body text or a URL, which have no such mark. In both cases cached OAuth
tokens are dropped, the query of an OAuth endpoint's URL is kept and not
checked, and the profile keeps the source file as it was. See
[Credential redaction](import.md#credential-redaction).

## Decoding a JWT

`anvil jwt TOKEN` decodes a token on this machine and prints it as JSON. It
needs no profile and never verifies the signature.

## Checking the SPIFFE Workload API

```
anvil workload probe [--endpoint unix:///path/to/socket] [--audience AUDIENCE] [--timeout-ms 5000] [--json]
```

It prints what the endpoint issues to this process, never keys or tokens.
Without `--endpoint` it uses `SPIFFE_ENDPOINT_SOCKET`; on Windows an endpoint is
`npipe:name`. `--audience` also requests a JWT-SVID and checks it locally; a
blank one is refused.
`--timeout-ms` is the deadline of each call. It needs no profile.
