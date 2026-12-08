// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// VrpcProvider options.
//
// `VrpcOptions` is a superset of ethers' `JsonRpcApiProviderOptions`: every
// stock JsonRpcProvider knob (batching, polling, etc.) is preserved and passed
// through to `super(...)`, plus the vRPC-specific knobs.

import type { HardwareVerifier, Logger } from "@w3tech.io/vrpc-core";
import type { JsonRpcApiProviderOptions } from "ethers";

/**
 * Options accepted by `VrpcProvider`. Extends `JsonRpcApiProviderOptions` so the
 * provider is a true one-line drop-in: any ethers option (e.g. `batchMaxCount`,
 * `polling`) is honored unchanged.
 *
 * Verification is always fail-closed (see `provider.ts`).
 */
export interface VrpcOptions extends JsonRpcApiProviderOptions {
  /**
   * Replay window (ms) forwarded to verification. Omitted → vrpc-core
   * default (60s). Tests pass a wide window to neutralize static-fixture
   * staleness.
   *
   * Note: `0` (exact-millisecond match) is only usable in tests that inject
   * `nowMs` into `verifyResponse`. `VrpcProvider` does NOT expose `nowMs`, so
   * `replayWindowMs: 0` in production will always reject due to clock skew —
   * do not use it outside fixture tests.
   */
  replayWindowMs?: number;
  /** Verified-pubkey cache TTL (ms) for the attestation seam; default 1h (vrpc-core). */
  pubkeyCacheTtlMs?: number;
  /**
   * `fetch` override for the attestation GET and the default hardware verifier's call — test
   * injectable. Internal. In Ankr Confidential RPC mode the attestation GET and the sealed
   * requests go through the `FetchRequest`, and through this `fetch` unless it has a
   * `getUrlFunc` of its own.
   */
  fetch?: typeof fetch;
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
  /**
   * Turns on Ankr Confidential RPC mode (`confidential: true`): every call is sealed to an attested
   * node. Requires a chain id. CCIP-Read is turned off, since it would send call data in
   * plaintext to a URL the contract names. A `getUrlFunc` set on the `FetchRequest` must not
   * follow redirects or retry.
   */
  confidential?: boolean;
  /**
   * Post-quantum verification, on unless `false`: the node is attested with the version 2 report
   * data, which also binds its ML-DSA-65 key, and every response must carry a valid
   * `vRPC-Signature-MLDSA65` (ML-DSA-65, FIPS 204) next to its Ed25519 signature. Applies in both
   * modes. `false` accepts Ed25519-only responses; a sidecar without ML-DSA-65 support needs it.
   */
  postQuantum?: boolean;
}
