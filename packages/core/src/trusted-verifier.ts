// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// TrustedVerifier: read the signature headers, find the node's attested ML-DSA-87 key in a TTL
// cache by `vRPC-Pubkey-MLDSA`, or attest the node once (shared, bounded by a deadline) on a miss,
// then verify the response with that key. A key is cached only after its attestation verified.

import type { HardwareVerifier } from "@w3tech.io/dstack-verify";
import { LRUCache } from "lru-cache";

import { attestNode } from "./attestation";
import { pickVrpcHeaders, truncateHex } from "./log-redact";
import type { Logger } from "./logger";
import { checkOptions, resolveSeams, type Seams } from "./options";
import type { SigningKey } from "./post-quantum";
import { type ResponseHeaders, readSignedHeaders, type VerifiedPair, verifySigned } from "./verify";

/** Default max distinct attested keys held in the cache before LRU eviction. */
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
  /** Attested-key cache TTL in ms; default {@link DEFAULT_PUBKEY_CACHE_TTL_MS}. */
  pubkeyCacheTtlMs?: number | undefined;
  /** Max distinct attested keys cached before LRU eviction; default 1024. */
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
}

/** Verifies signed responses and attests each unknown signing key once per cache TTL. */
export class TrustedVerifier {
  private readonly cache: LRUCache<string, SigningKey>;
  private readonly inflight = new Map<string, Promise<SigningKey>>();
  private readonly attestationUrl: string;
  private readonly headers: Record<string, string>;
  private readonly seams: Seams;
  private readonly ttlMs: number;

  constructor(opts: TrustedVerifierOptions) {
    const { chainId, replayWindowMs, pubkeyCacheTtlMs: ttlMs } = checkOptions(opts, ["chainId"]);
    this.ttlMs = ttlMs;
    this.cache = new LRUCache<string, SigningKey>({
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
   * Reads the signature headers (throws propagate), takes the key named by `vRPC-Pubkey-MLDSA`
   * from the cache or from a shared `attestNode` on a miss, then verifies the ML-DSA-87 signature
   * and the timestamp with it. Only keys of a verified version 2 attestation are cached.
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

    const signed = readSignedHeaders(headers);
    const { pubkeyHash } = signed;
    let key = this.cache.peek(pubkeyHash);
    const fresh = key !== undefined;
    logger?.debug("cache.lookup", {
      pubkeyHash,
      hit: fresh,
      ...(fresh ? { note: "cached → skip attestation" } : {}),
    });
    if (key === undefined) {
      // No await between the cache check and registering the flight: concurrent callers share it.
      let flight = this.inflight.get(pubkeyHash);
      if (flight === undefined) {
        flight = this.attest(pubkeyHash, signed.nodeId).finally(() =>
          this.inflight.delete(pubkeyHash),
        );
        this.inflight.set(pubkeyHash, flight);
      }
      key = await flight;
    }
    return verifySigned(requestBytes, responseBytes, signed, key, verifyOptions);
  }

  private async attest(pubkeyHash: string, nodeId: string | undefined): Promise<SigningKey> {
    const { pubkey } = await attestNode({
      transport: this.seams.transport,
      attestationUrl: this.attestationUrl,
      headers: this.headers,
      hardwareVerifier: this.seams.hardwareVerifier,
      logger: this.seams.logger,
      expectPubkeyHash: pubkeyHash,
      nodeId,
    });
    const key: SigningKey = { pubkey, pubkeyHash };
    this.cache.set(pubkeyHash, key);
    this.seams.logger?.debug("cache.store", { pubkeyHash, ttlMs: this.ttlMs });
    return key;
  }
}
