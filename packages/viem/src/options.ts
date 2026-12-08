// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// vrpcHttp transport options. Mirrors vrpc-ethers' VrpcOptions knobs plus the
// viem-specific passthroughs: `headers` (x-api-key / gateway route) and an
// injectable `fetchFn` seam. All verification lives in vrpc-core; these only feed it.

import type { HardwareVerifier, Logger } from "@w3tech.io/vrpc-core";

/**
 * Options for `vrpcHttp(url, opts?)`. All optional with safe defaults. Always
 * fail-closed (see `transport.ts`). The chain id bound into the signed pre-image
 * comes from the viem client's `chain` (`chain.id`); with no chain set it is
 * auto-derived from a verified `eth_chainId` bootstrap on the first request.
 */
export interface VrpcHttpOptions {
  /**
   * `true` turns on Ankr Confidential RPC mode; the client must then declare `chain`.
   * `headers`, `fetchFn` and `timeout` apply to both the attestation and the sealed request.
   */
  confidential?: boolean;
  /**
   * Post-quantum verification, on unless `false`: the node is attested with the version 2 report
   * data, which also binds its ML-DSA-65 key, and every response must carry a valid
   * `vRPC-Signature-MLDSA65` (ML-DSA-65, FIPS 204) next to its Ed25519 signature. Applies in both
   * modes. `false` accepts Ed25519-only responses; a sidecar without ML-DSA-65 support needs it.
   */
  postQuantum?: boolean;
  /**
   * Replay window (ms) forwarded to `verifyResponse`. Omitted → vrpc-core
   * default (60s). Tests pass a wide window to neutralize static-fixture
   * staleness.
   *
   * Note: `0` (exact-millisecond match) is only usable in tests that inject
   * `nowMs` into `verifyResponse`. The transport does NOT expose `nowMs`, so
   * `replayWindowMs: 0` in production will always reject due to clock skew —
   * do not use it outside fixture tests.
   */
  replayWindowMs?: number;
  /**
   * Extra request headers (e.g. `x-api-key`, or the gateway `chain_vrpc` route
   * header). Applied to BOTH the JSON-RPC POST and the internal attestation
   * fetch, so a single auth set here covers both legs. `content-type:
   * application/json` is always set by the transport.
   */
  headers?: Record<string, string>;
  /**
   * Injectable fetch seam (mirrors viem's `http` transport `fetchFn`). Defaults
   * to the global `fetch`. Lets tests drive the transport offline and consumers
   * pass a routing fetch wrapper. In Ankr Confidential RPC mode it must honour
   * `init.redirect` (`"manual"`) and must not retry: a followed redirect or a retry
   * resends the encrypted request and the API key.
   */
  fetchFn?: (url: string, init: RequestInit) => Promise<Response>;
  /**
   * Per-request HTTP timeout (ms) applied to the own `fetch` as an
   * `AbortSignal.timeout`. Mirrors viem `http()` resolution
   * (`config.timeout ?? 10_000`): when omitted, the client-injected timeout is
   * used, falling back to 10s.
   */
  timeout?: number;
  /** Verified-pubkey cache TTL (ms) forwarded to the verifier; default 1h. */
  pubkeyCacheTtlMs?: number;
  /**
   * Internal / advanced. Override the mandatory hardware-signature verifier
   * (default: the Phala cloud verifier wired by vrpc-core). Point it at a
   * self-hosted endpoint, a future local-DCAP verifier, or a no-network test
   * mock. Hardware verification is always-on and cannot be disabled — omitting
   * this just keeps the cloud default.
   */
  hardwareVerifier?: HardwareVerifier;
  /**
   * Internal / advanced. Opt-in debug logger forwarded to verification to
   * narrate the verify flow at debug level. Omitted → the SDK stays silent
   * (no-op logger). Use `createConsoleLogger()` from `@w3tech.io/vrpc-core` for
   * a ready-made `console.debug` sink. The logger never throws-through
   * (safe-wrapped in core) and never logs secrets (headers redacted, bytes
   * truncated) — it is observability only, never part of the verify decision.
   */
  logger?: Logger;
}
