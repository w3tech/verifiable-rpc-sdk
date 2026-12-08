// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// TrustedVerifier: `verifyResponse`, then a TTL pubkey cache, then one shared `attestNode` per
// unknown signer, bounded by a deadline. A pubkey is cached only after its attestation verified.
// With `postQuantum` on, the cache also holds the node's attested ML-DSA-65 key, and every
// response's ML-DSA-65 signature is checked against it.

import type { HardwareVerifier } from "@w3tech.io/dstack-verify";
import { LRUCache } from "lru-cache";

import { attestNode } from "./attestation";
import { pickVrpcHeaders, truncateHex } from "./log-redact";
import type { Logger } from "./logger";
import { checkOptions, resolveSeams, type Seams } from "./options";
import { readPostQuantumSignature, verifyPostQuantumSignature } from "./post-quantum";
import { type ResponseHeaders, type VerifiedPair, verifySignedResponse } from "./verify";

/** Default max distinct verified pubkeys held in the cache before LRU eviction. */
const DEFAULT_PUBKEY_CACHE_MAX = 1024;

/** Construction options for {@link TrustedVerifier}. */
export interface TrustedVerifierOptions {
  /**
   * Opaque chain id string bound into the canonical pre-image as
   * `sha256(utf8(chainId))` at bytes [0..32]. MUST match the chain id string
   * the sidecar was configured with — mismatch produces a `BadSignature` even
   * on intact responses. Validated synchronously at construction; an invalid
   * id, like any other bad option, throws `InvalidOption`.
   */
  chainId: string;
  /** Allowed skew between client clock and signed timestamp; default 60_000 ms. */
  replayWindowMs?: number | undefined;
  /** Full attestation endpoint URL, e.g. `https://rpc.ankr.com/arbitrum_vrpc/attestation`. */
  attestationUrl: string;
  /** Extra request headers for the attestation fetch (e.g. `x-api-key`). */
  headers?: Record<string, string> | undefined;
  /** `fetch` override — defaults to `globalThis.fetch`. */
  fetch?: typeof fetch | undefined;
  /** Verified-pubkey cache TTL in ms; default {@link DEFAULT_PUBKEY_CACHE_TTL_MS}. */
  pubkeyCacheTtlMs?: number | undefined;
  /** Max distinct verified pubkeys cached before LRU eviction; default 1024. */
  pubkeyCacheMax?: number | undefined;
  /**
   * Hardware-signature verifier wired into the policy and run (mandatorily) by
   * `verifyDstackAttestation`. Defaults to the Phala {@link createCloudVerifier}
   * — i.e. hardware verification is ALWAYS on. Override to point at a self-hosted
   * endpoint, a future local-DCAP verifier, or (in tests) a no-network mock.
   */
  hardwareVerifier?: HardwareVerifier | undefined;
  /**
   * OPT-IN debug logger. Inject to narrate the verify flow; omit (the default)
   * and the SDK stays silent. A throwing `debug()` is swallowed, so it can never
   * break verification.
   */
  logger?: Logger | undefined;
  /**
   * Post-quantum verification, on unless `false`: the node is attested with the version 2 report
   * data, which also binds its ML-DSA-65 key, and every response must carry a valid
   * `vRPC-Signature-MLDSA65` next to its Ed25519 signature. `false` accepts Ed25519-only responses
   * and attests the Ed25519 key alone; a sidecar without ML-DSA-65 support needs it.
   */
  postQuantum?: boolean | undefined;
}

/** The node's attested ML-DSA-65 key; `undefined` with `postQuantum` off. */
type AttestedKeys = { mldsaPubkey: Uint8Array | undefined };

/** Verifies signed responses and attests each unknown signer once per cache TTL. */
export class TrustedVerifier {
  private readonly cache: LRUCache<string, AttestedKeys>;
  private readonly inflight = new Map<string, Promise<AttestedKeys>>();
  private readonly attestationUrl: string;
  private readonly headers: Record<string, string>;
  private readonly seams: Seams;
  private readonly ttlMs: number;
  private readonly postQuantum: boolean;

  constructor(opts: TrustedVerifierOptions) {
    const {
      chainId,
      replayWindowMs,
      pubkeyCacheTtlMs: ttlMs,
      postQuantum,
    } = checkOptions(opts, ["chainId"]);
    this.ttlMs = ttlMs;
    this.postQuantum = postQuantum;
    this.cache = new LRUCache<string, AttestedKeys>({
      max: opts.pubkeyCacheMax ?? DEFAULT_PUBKEY_CACHE_MAX,
      ttl: ttlMs,
      updateAgeOnGet: false,
      updateAgeOnHas: false,
    });
    this.attestationUrl = opts.attestationUrl;
    this.headers = opts.headers ?? {};
    this.seams = resolveSeams(opts, chainId, replayWindowMs);
  }

  /**
   * `verifyResponse` (throws propagate), then the cache, then a shared `attestNode` on a miss; caches
   * only after success. With `postQuantum` on, the ML-DSA-65 header is read before the attestation
   * and its signature verified after it.
   */
  async verify(
    requestBytes: Uint8Array,
    responseBytes: Uint8Array,
    headers: ResponseHeaders,
  ): Promise<VerifiedPair> {
    const { logger, verifyOptions } = this.seams;
    if (logger) {
      // Only vrpc-* headers are logged, never authorization or x-api-key.
      const headerRecord: Record<string, string> =
        headers instanceof Headers ? Object.fromEntries(headers.entries()) : { ...headers };
      logger.debug("verify.start", {
        chainId: verifyOptions.chainId,
        req: truncateHex(requestBytes),
        res: truncateHex(responseBytes),
        headers: pickVrpcHeaders(headerRecord),
      });
    }

    const { pair, preImage } = await verifySignedResponse(
      requestBytes,
      responseBytes,
      headers,
      verifyOptions,
    );

    const pubkeyHex = pair.verification.pubkeyHex;
    // Read first: a response without a usable ML-DSA-65 signature never triggers an attestation.
    const mldsaSignature = this.postQuantum
      ? readPostQuantumSignature(headers, pubkeyHex)
      : undefined;
    let keys = this.cache.peek(pubkeyHex);
    const fresh = keys !== undefined;
    logger?.debug("cache.lookup", {
      pubkeyHex,
      hit: fresh,
      ...(fresh ? { note: "cached → skip attestation" } : {}),
    });
    if (keys === undefined) {
      // No await between the cache check and registering the flight: concurrent callers share it.
      let flight = this.inflight.get(pubkeyHex);
      if (flight === undefined) {
        flight = this.attest(pubkeyHex, pair.nodeId).finally(() => this.inflight.delete(pubkeyHex));
        this.inflight.set(pubkeyHex, flight);
      }
      keys = await flight;
    }
    if (mldsaSignature !== undefined) {
      verifyPostQuantumSignature(mldsaSignature, preImage, keys.mldsaPubkey, pubkeyHex, logger);
    }
    return pair;
  }

  private async attest(pubkeyHex: string, nodeId: string | undefined): Promise<AttestedKeys> {
    const { mldsaPubkey } = await attestNode({
      transport: this.seams.transport,
      attestationUrl: this.attestationUrl,
      headers: this.headers,
      hardwareVerifier: this.seams.hardwareVerifier,
      logger: this.seams.logger,
      expectPubkey: pubkeyHex,
      nodeId,
      postQuantum: this.postQuantum,
    });
    const keys: AttestedKeys = { mldsaPubkey };
    this.cache.set(pubkeyHex, keys);
    this.seams.logger?.debug("cache.store", { pubkeyHex, ttlMs: this.ttlMs });
    return keys;
  }
}
