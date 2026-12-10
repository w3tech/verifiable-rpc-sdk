# @w3tech.io/vrpc-proxy

Verifying reverse proxy for vRPC endpoints — get vRPC protection with **zero code
change**. Stand the proxy up in your infrastructure and route your RPC traffic
through it: any client, any language (Go, Rust, Python, curl, existing TypeScript
apps), any backend architecture. By default (open mode) it forwards each request
body verbatim to the configured upstream vRPC endpoint, verifies every response with
`@w3tech.io/vrpc-core` (ML-DSA-87 signature + attestation, fail-closed), and relays
verified bytes back unchanged. An unverified body is never returned to the client.

Docker is the intended deployment (drops in as a sidecar/service); an npx CLI is
provided for local runs.

For what vRPC proves, the attestation flow, and the trust boundary, see the
[Quickstart and how-it-works guide](../../docs/quickstart.md).

One proxy instance serves exactly one blockchain: a single upstream vRPC
endpoint (`--upstream`) bound to a single chain id (`--chain-id`). Run one
instance per chain.

> 🚧 **Note:** a multichain proxy (routing several chains through one instance)
> is in development.

## Run with Docker

```sh
docker run --rm -p 8969:8969 ghcr.io/w3tech/vrpc-proxy --upstream <url> --chain-id <id>
```

The image binds `0.0.0.0:8969` by default (baked `VRPC_PROXY_LISTEN`) so port
mapping works; `--listen` or the env var still override it. The image is
amd64-only and has no `HEALTHCHECK` (distroless runtime, no health endpoint);
`docker run --init` is optional — SIGTERM is already handled.

The image is published to GHCR on each release tag, tagged with the bare version
(`<version>` below, e.g. `0.5.0`, no `v`) and, for a non-prerelease version,
`latest`. `latest` follows the newest release: 0.5.0 and later need sidecar 0.6.0 or later, so a
proxy in front of older nodes pins `0.4.0`. Until the package is made public, `docker login ghcr.io` is required to
pull.

## Run with npx (local)

```sh
npx @w3tech.io/vrpc-proxy --upstream <url> --chain-id <id>
```

Requires Node.js 24 or later (npx and repo runs); the image ships its own Node 26.

### Verify the image

Every release image is cosign-signed and provenance-attested by CI. Verify the
signature — proves the image was pushed by this repo's release workflow:

```sh
cosign verify ghcr.io/w3tech/vrpc-proxy:<version> \
  --certificate-identity-regexp 'https://github\.com/w3tech/verifiable-rpc-sdk/\.github/workflows/publish\.yml@.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Verify the image's build provenance — proves which workflow, commit, and repo
built exactly these bytes:

```sh
gh attestation verify oci://ghcr.io/w3tech/vrpc-proxy:<version> -R w3tech/verifiable-rpc-sdk
```

Verify a standalone copy of the bundled `cli.js` (extracted from the image) —
any distributed copy of the bundle file is attested per release. Attestation
matches by file **digest**, so the local filename does not matter:

```sh
# extract the exact bundle the release attested, from the pushed image
cid=$(docker create ghcr.io/w3tech/vrpc-proxy@sha256:<digest>)
docker cp "$cid":/app/cli.js ./cli.js && docker rm "$cid"

gh attestation verify ./cli.js -R w3tech/verifiable-rpc-sdk
```

## Usage (repo run)

The proxy imports the built `dist` of `@w3tech.io/vrpc-core` and
`@w3tech.io/dstack-verify`, so build the workspace first:

```sh
pnpm install
pnpm -r build
pnpm run proxy -- --upstream https://rpc.ankr.com/arbitrum_vrpc --chain-id 42161 --api-key <key>
```

Inside the package:
`pnpm --filter @w3tech.io/vrpc-proxy start -- --upstream <url> --chain-id <id>`.

## Flags and environment variables

CLI flag wins over env var, env var wins over the default. An empty
`VRPC_PROXY_API_KEY` or `VRPC_PROXY_CONFIDENTIAL` counts as unset. Any other env
var set to an empty string is not unset: it is validated as given and stops the
proxy at startup.

| Flag | Env var | Default | Description |
| ---- | ------- | ------- | ----------- |
| `--upstream` (required) | `VRPC_PROXY_UPSTREAM` | — | vRPC endpoint URL (e.g. `https://rpc.ankr.com/arbitrum_vrpc`), the target of RPC requests (in open mode the client path and query are appended, see [Failure semantics](#failure-semantics)); the attestation sub-route is derived from it (same single-URL model as the SDK) |
| `--chain-id` (required) | `VRPC_PROXY_CHAIN_ID` | — | Chain id (opaque string, validated at startup) |
| `--api-key` | `VRPC_PROXY_API_KEY` | — | Optional API key sent as `x-api-key` to both the upstream and the attestation endpoint. On open-mode RPC requests a client-supplied `x-api-key` header takes precedence; the attestation fetch always sends only this key. In Ankr Confidential RPC mode a client-supplied `x-api-key` is ignored and only this key (or the key in the `--upstream` path) is used |
| `--listen` | `VRPC_PROXY_LISTEN` | `127.0.0.1:8969` | Listen `host:port` |
| `--timeout` | `VRPC_PROXY_TIMEOUT` | `30000` | Timeout of each upstream request, attestation fetch and cloud (Phala) attestation verify call, ms. It bounds connecting, waiting for the response headers and each pause in the body; it is not a total deadline. The Phala verify call also has a fixed 10 s limit and a whole attestation a fixed 60 s limit; a larger value does not extend them |
| `--replay-window` | `VRPC_PROXY_REPLAY_WINDOW` | core default (`60000`) | Replay window, ms |
| `--attestation-cache-ttl` | `VRPC_PROXY_ATTESTATION_CACHE_TTL` | core default (`3600000`) | How long a verified attestation (per `vRPC-Pubkey-MLDSA` signing key) is reused before re-attestation, ms. In Ankr Confidential RPC mode: how long the pinned node is kept |
| `--log-level` | `VRPC_PROXY_LOG_LEVEL` | `error` | `silent` (no log lines), `error` (every error response as `proxy.error`, and a failed startup attestation in Ankr Confidential RPC mode as `proxy.attestFailed`), or `debug` (adds a per-request trace and core's events). Log lines go to stderr as `[vrpc-proxy] <level> <event> {json}`; the startup banner and warnings go to stderr at every level |
| `--max-body-bytes` | `VRPC_PROXY_MAX_BODY_BYTES` | `33554432` (32 MiB) | Request/response body cap |
| `--confidential` | `VRPC_PROXY_CONFIDENTIAL` | off | Ankr Confidential RPC mode (see below). The flag takes no value, so it cannot turn off a mode the env var turned on. The env var accepts `1`, `true`, `0`, `false` (any case); any other value stops the proxy at startup unless `--confidential` is also passed |

A query on `--upstream` reaches only open-mode RPC requests: the attestation URL,
and in Ankr Confidential RPC mode both URLs, drop it, and the proxy prints a
startup warning. Pass the key with `--api-key` or in the `--upstream` path instead.

## Failure semantics

The proxy fails closed: a response that cannot be verified is never relayed —
zero upstream body bytes reach the client. Every error path responds with a
typed JSON body:

```json
{ "error": { "kind": "...", "message": "...", "traceId": "...", "executed": "unknown" } }
```

If the client has disconnected, or the status line is already sent, the proxy
closes the connection instead.

`traceId` is present only when the upstream answered with an `x-shark-trace-id`
header (the same value also appears as a `traceId` field in the `proxy.error`
log line) — use it to correlate a fail-closed error with the upstream's logs.
`executed` is present only on errors from core (see below the table).

One row per `ProxyError` kind used in open mode (source of truth:
`src/errors.ts`); `UnsupportedMediaType` is used only in
[Ankr Confidential RPC mode](#ankr-confidential-rpc-mode):

| Error kind | HTTP status | Thrown when |
| ---------- | ----------- | ----------- |
| `Config` | — (startup: message on stderr, exit 1 before the socket binds) | Invalid or missing startup configuration. Core's `InvalidOption` (e.g. a bad `--chain-id`) exits the same way; a failed bind (e.g. `EADDRINUSE`) also exits 1 |
| `BodyTooLarge` | `413` | Inbound request body exceeds the configured cap |
| `UpstreamTimeout` | `504` | Upstream did not answer within the configured timeout |
| `UpstreamConnect` | `502` | Upstream connection or dispatch failed (DNS, refused, reset, TLS, …) |
| `UpstreamBodyTooLarge` | `502` | Upstream response body exceeds the cap — cannot be safely verified |
| `UnsignedUpstream` | `502` | Upstream answered without vRPC signature headers — not a vRPC endpoint, or an unsigned gateway error |
| `DecodeFailed` | `502` | Upstream body failed to decode under its declared `Content-Encoding` (unknown coding or corrupt stream) — cannot verify |
| `Internal` | `502` | Unexpected internal failure — generic message, no details leaked |

Errors from core respond with the same JSON shape, carrying core's `kind`
discriminator and `executed`, which in open mode is always `"unknown"` (the
request already reached the upstream). Verification failures (`BadSignature`,
`StaleTimestamp`, `AttestationFailed`, …) and any other core error respond `502`;
`AttestationUnavailable` (the attestation could not be fetched or checked)
responds `503`, `504` on timeout, or `429` when the attestation endpoint answered
`429`. A node on a sidecar older than 0.6.0 sends no `vRPC-Signature-MLDSA`, so
every response from it is `MissingHeader` (`502`).

In open mode, verified responses are relayed verbatim — body bytes, `Content-Encoding`, and
`vRPC-*` headers untouched.

In open mode, the request goes upstream with its method, body bytes and headers, except
hop-by-hop headers, `host` and `content-length`. The client path is appended to
the `--upstream` path after dot segments are resolved, so it cannot climb above
it; the `--upstream` query goes before the client's query. A request to `/` goes
to the `--upstream` URL as is.

## Ankr Confidential RPC mode

What the gateway and the node can see, the limits and the errors are described in
the [core Ankr Confidential RPC mode section](../core/README.md#ankr-confidential-rpc-mode).

With `--confidential`, the proxy attests one node at startup through the
upstream's `/attestation` route and pins it. The pin is kept until
`--attestation-cache-ttl` expires or the answer to a sealed request blames the
node, for example a failed verification or decryption, an unexpected response,
or a gateway refusal other than `413`/`429`. A transport failure, a stale timestamp and a
`413`/`429` refusal keep the pin. Once the pin is dropped, the next request
attests again and may pin a different node. Every client request — JSON-RPC,
batch or any REST path — is sealed to that node's attested X-Wing key and sent to
`<upstream>/confidential?node_id=<pinned node id>`. The answer is verified against the pinned
node and decrypted before it is relayed. One proxy pins one node; run more
proxies to scale.

**The proxy talks to the node encrypted and returns the answer already
decrypted, so the connection between your client and the proxy carries
plaintext. Protecting it is your responsibility.** The bind defaults are
unchanged (`127.0.0.1:8969` with npx, `0.0.0.0:8969` in the image) and the
proxy prints no warning.

Sent upstream: only the configured API key, `content-type: message/ohttp-req`,
`accept-encoding: identity` and the pinned node id in the `node_id` query
parameter. A query on `--upstream` is dropped. No client header is sent to the
gateway. Only
the request's `content-type` and `accept`, with its method, path, query and
body, travel inside the encrypted request to the node.

Relayed to the client: the node's status, `content-type`, a computed
`content-length` and the body. No `vRPC-*` or other upstream header.

Any client path becomes the encrypted request: JSON-RPC, a JSON-RPC batch and
REST paths with their query. A batch is one encrypted request; above 1000 calls
the node answers `413` `urn:vrpc:error:batch-too-large` without running any call
in it, and the proxy relays that answer. The node's own answers
(`application/problem+json` with a `urn:vrpc:error:*` type) are relayed with
their status, like any other answer.

The upstream nodes need `verifiable-rpc-sidecar` 0.6.0 or later; see
[Runtimes and versions](../core/README.md#runtimes-and-versions).

Refused locally, with nothing sent upstream:

- a request with `content-encoding`, or a body without `content-type` → `415`;
- a request-target or method the encrypted request cannot carry (dot-segments,
  `//`, absolute-form, `TRACE`, a body on `GET`/`HEAD`) → `400`. `CONNECT` is
  closed by the HTTP server without a response.

A failed startup attestation does not stop the proxy; the next request attests
again. The proxy never retries a failed request.

Errors use the same JSON shape and carry no `traceId`; `executed` is present
where the table below gives a value:

```json
{ "error": { "kind": "AttestationUnavailable", "message": "...", "executed": "no" } }
```

- `"no"`: the gateway or node did not run this attempt (an edge retry may have
  run an earlier attempt of the same call).
- `"unknown"`: the call may have run; check state before resending a
  state-changing call.

| Error kind | HTTP status | `executed` | When |
| ---------- | ----------- | ---------- | ---- |
| `BodyTooLarge` | `413` | — | Inbound request body exceeds the configured cap |
| `UnsupportedMediaType` | `415` | — | Request has `content-encoding`, or a body without `content-type` |
| `InvalidInnerRequest` | `400` | `no` | Request-target or method cannot be sealed |
| `AttestationUnavailable` | `503` / `429` / `504` | `no` | Attestation failed (`429`: gateway rate limit, `504`: timeout) |
| `RequestRejected` | `413` / `429` / `502` | `no` | Gateway refused the sealed request (`413` and `429` pass through, any other refusal is `502`) |
| `UnexpectedResponse` | `502` | `unknown` | Upstream answered with something other than a sealed response |
| `UpstreamTimeout` | `504` | `unknown` | Upstream did not answer within the configured timeout |
| `UpstreamConnect` / `UpstreamBodyTooLarge` / `DecodeFailed` | `502` | `unknown` | Connection failed, response over the cap, or undecodable body |
| `TransportFailed` | `502` | `unknown` | Any other transport failure |
| `BadSignature` / `StaleTimestamp` / `MissingHeader` / `MalformedHeader` / `ConfidentialSignerMismatch` / `ConfidentialDecryptFailed` / `MalformedConfidentialResponse` | `502` | `unknown` | The answer to the sealed request failed verification |
| `AttestationFailed` | `502` | `no` | The attestation failed verification; the sealed request was not sent |
| `InternalError` | `502` | `no` / `unknown` | Unexpected failure in the client (`no` before the sealed request was sent) |
| `Internal` | `502` | — | Unexpected internal failure |

## Programmatic use

```ts
import { createProxyServer, parseConfig } from "@w3tech.io/vrpc-proxy";

const config = parseConfig(
  ["--upstream", "https://rpc.ankr.com/arbitrum_vrpc", "--chain-id", "42161"],
  process.env,
);
const server = createProxyServer(config);
server.listen(config.listenPort, config.listenHost);
```

`parseConfig(argv, env)` applies the same flags, env vars and checks as the CLI.
It throws `ConfigError` or core's `InvalidOption`, and leaves `config.warnings`
for you to print. `createProxyServer(config)` returns an `http.Server` that is not
listening yet; call `listen()` yourself. The `ProxyError` classes are exported
for `instanceof` checks.

## Example

See [`examples/04-proxy.ts`](../../examples/04-proxy.ts) at the repo root: the proxy spawned as a child
process and queried by a plain `fetch` client that imports zero SDK code —
verified result plus the passed-through `vRPC-*` headers printed. Run with
`pnpm example:04-proxy`.
