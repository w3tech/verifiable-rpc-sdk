// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Transport-agnostic verify seam.
//
// `verifyResponse` is a free function so both the ethers `_send` override and
// the viem `custom` transport can feed raw request bytes + raw
// (content-decoded) response bytes + response headers through ONE verify path
// without any client-lib knowledge — there is exactly one verify implementation.
//
// Steps performed:
//   1. Header parse — missing -> MissingHeader
//   2. Header validate — bad shape -> MalformedHeader
//   3. `vRPC-Pubkey-MLDSA` must name the attested key -> BadSignature
//   4. Canonical 104-byte pre-image reconstruct (buildPreImage, verbatim)
//   5. ML-DSA-87 verify — false -> BadSignature
//   6. Replay-window check (AFTER signature verify) -> StaleTimestamp
//
// The Ed25519 `vRPC-Signature` and `vRPC-Pubkey` headers that sidecars still send are ignored.
// This function operates on whatever bytes it is given: the caller hands it the
// already content-decoded request/response bytes (exactly like buildPreImage).
// It does NOT know about fetch, JSON-RPC envelopes, accept-encoding, or JSON
// parsing — those stay in the transport layer.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";

import { BadSignature, MalformedHeader, MissingHeader, StaleTimestamp } from "./errors";
import type { Logger } from "./logger";
import {
  MLDSA87_SIGNATURE_BYTES,
  pubkeyHashOf,
  type SigningKey,
  verifyMldsa,
} from "./post-quantum";
import { buildPreImage, U64_MAX, validateChainId } from "./preimage";

export const DEFAULT_REPLAY_WINDOW_MS = 60_000;

const SIGNATURE_HEADER = "vRPC-Signature-MLDSA";
const PUBKEY_HASH_HEADER = "vRPC-Pubkey-MLDSA";
const TIMESTAMP_HEADER = "vRPC-Timestamp";
const NODE_ID_HEADER = "vRPC-NodeId";
const LEGACY_SIGNATURE_HEADER = "vRPC-Signature";

const NO_MLDSA =
  "the node or gateway does not serve ML-DSA-87 signatures: a sidecar older than 0.6.0, or a gateway that drops the header";
const SIGNATURE_BASE64_CHARS = 6172;
// RFC 4648 section 4 with padding: 4627 bytes are 6172 chars ending in "==", with zero pad bits.
const SIGNATURE_BASE64_RE = /^[A-Za-z0-9+/]{6169}[AQgw]==$/;
const PUBKEY_HASH_RE = /^0x[0-9a-f]{64}$/;
const TIMESTAMP_RE = /^\d{1,20}$/;
export const NODE_ID_RE = /^[^,]+$/;

/**
 * Headers as they may arrive from any transport: a `Headers` object (fetch /
 * viem), or a plain `Record` (ethers `FetchResponse.headers` is a lowercased
 * `Record`; some transports preserve mixed case). Access is case-insensitive so
 * neither adapter can smuggle a header shape that bypasses validation.
 */
export type ResponseHeaders = Headers | Record<string, string>;

export interface VerifyResponseOptions {
  /**
   * Opaque chain id string bound into the canonical pre-image as
   * `sha256(utf8(chainId))` at bytes [0..32]. MUST match the chain id string
   * the sidecar was configured with — mismatch produces a `BadSignature` even
   * on intact responses. Validated at entry (`validateChainId`); an invalid id
   * throws `InvalidChainId` before any header parsing.
   */
  chainId: string;
  /**
   * The node's ML-DSA-87 public key (2592 bytes): `pubkey` of a version 2 `/attestation` answer
   * whose quote you verified. `vRPC-Pubkey-MLDSA` must be its SHA-256.
   */
  pubkey: Uint8Array;
  /**
   * Allowed skew between the client clock and the sidecar's signed timestamp.
   * Default 60_000 ms. `0` rejects anything but an exact-millisecond match —
   * useful for tests, not for production.
   */
  replayWindowMs?: number;
  /**
   * Injected wall clock (unix ms) for the replay-window check. Defaults to
   * `BigInt(Date.now())`. Injectable for deterministic tests.
   */
  nowMs?: bigint;
  /**
   * INTERNAL opt-in narration sink, threaded in by `TrustedVerifier.verify`
   * (the verifier's safe-wrapped `this.logger`). NOT a public adapter option:
   * it exists so the preimage/signature/timestamp steps can narrate from within
   * `verifyResponse`. Omitted (the default) keeps this path silent.
   */
  logger?: Logger;
}

/** {@link VerifyResponseOptions} without the key, which the caller resolves per response. */
export type SignatureCheckOptions = Omit<VerifyResponseOptions, "pubkey">;

export interface VerifiedPair {
  /** The verified (content-decoded) response body bytes, exactly as signed. */
  responseBytes: Uint8Array;
  /**
   * The serving node's id from the `vRPC-NodeId` response header, used to fetch
   * that node's attestation via the gateway. Absent when the proxy is older and does
   * not emit the header.
   */
  nodeId?: string;
  verification: {
    /** `vRPC-Pubkey-MLDSA`: `0x` + SHA-256 of the node's ML-DSA-87 key, 64 lowercase hex chars. */
    pubkeyHash: string;
    timestampMs: bigint;
    /** sha256 of the 104-byte canonical pre-image, for diagnostics. */
    preImageSha256: Uint8Array;
  };
}

/** The signature headers of a response, parsed and shape-checked. */
export interface SignedHeaders {
  signature: Uint8Array;
  pubkeyHash: string;
  timestampMs: bigint;
  nodeId: string | undefined;
}

/**
 * Case-insensitive header lookup over `Headers | Record<string, string>`.
 * Returns `null` when absent or not a string (matching `Headers.get` semantics).
 */
export function getHeader(headers: ResponseHeaders, name: string): string | null {
  // Duck-typed: a polyfilled or cross-realm Headers fails instanceof.
  if (typeof (headers as { get?: unknown }).get === "function") {
    const value: unknown = (headers as Headers).get(name);
    return typeof value === "string" ? value : null;
  }
  const lower = name.toLowerCase();
  for (const [key, value] of Object.entries(headers as Record<string, unknown>)) {
    if (key.toLowerCase() === lower) {
      return typeof value === "string" ? value : null;
    }
  }
  return null;
}

/**
 * True if the response carries a vRPC signature header — i.e. it is a signed
 * vRPC response, not a bare transport error. Lets adapters distinguish a signed
 * `{error}` body from an unsigned gateway failure WITHOUT hardcoding the wire
 * header name (the contract stays owned by core). The Ed25519 `vRPC-Signature` of a
 * sidecar older than 0.6.0 counts too, so verification reports what is missing.
 */
export function isSignedVrpcResponse(headers: ResponseHeaders): boolean {
  return (
    getHeader(headers, SIGNATURE_HEADER) !== null ||
    getHeader(headers, LEGACY_SIGNATURE_HEADER) !== null
  );
}

/** Reads and shape-checks the signature headers; throws `MissingHeader` or `MalformedHeader`. */
export function readSignedHeaders(headers: ResponseHeaders): SignedHeaders {
  const signatureB64 = getHeader(headers, SIGNATURE_HEADER);
  if (signatureB64 === null) {
    throw new MissingHeader(SIGNATURE_HEADER, NO_MLDSA);
  }
  const pubkeyHash = getHeader(headers, PUBKEY_HASH_HEADER);
  if (pubkeyHash === null) {
    throw new MissingHeader(PUBKEY_HASH_HEADER);
  }
  const tsRaw = getHeader(headers, TIMESTAMP_HEADER);
  if (tsRaw === null) {
    throw new MissingHeader(TIMESTAMP_HEADER);
  }
  // Optional — older proxies omit it, in which case nodeId stays absent.
  const nodeId = getHeader(headers, NODE_ID_HEADER);

  if (!SIGNATURE_BASE64_RE.test(signatureB64)) {
    throw new MalformedHeader(
      SIGNATURE_HEADER,
      signatureB64.length > 64
        ? `${signatureB64.slice(0, 16)}…(${signatureB64.length} chars)`
        : signatureB64,
      `expected standard base64 of ${MLDSA87_SIGNATURE_BYTES} bytes (${SIGNATURE_BASE64_CHARS} chars)`,
    );
  }
  if (!PUBKEY_HASH_RE.test(pubkeyHash)) {
    throw new MalformedHeader(
      PUBKEY_HASH_HEADER,
      pubkeyHash,
      "expected 0x + 64 lowercase hex chars",
    );
  }
  const timestampMs = TIMESTAMP_RE.test(tsRaw) ? BigInt(tsRaw) : null;
  if (timestampMs === null || timestampMs > U64_MAX) {
    throw new MalformedHeader(TIMESTAMP_HEADER, tsRaw, "expected decimal u64 ms");
  }
  if (nodeId !== null && !NODE_ID_RE.test(nodeId)) {
    throw new MalformedHeader(NODE_ID_HEADER, nodeId, "expected a single node id");
  }
  return {
    signature: Uint8Array.from(atob(signatureB64), (c) => c.charCodeAt(0)),
    pubkeyHash,
    timestampMs,
    nodeId: nodeId ?? undefined,
  };
}

/**
 * Verify a (requestBytes, rawResponseBytes, responseHeaders) triple against the
 * canonical pre-image signed by the sidecar, with the node's attested ML-DSA-87 key.
 * Transport-agnostic: the caller supplies already content-decoded bytes and the raw
 * response headers.
 *
 * Throws a typed `VerificationError` subclass on any failure:
 *   - `InvalidChainId`  — the configured chain id failed validation
 *   - `MissingHeader`   — a required `vRPC-*` header is absent
 *   - `MalformedHeader` — a header is present but fails shape validation
 *   - `BadSignature`    — `vRPC-Pubkey-MLDSA` names another key, or ML-DSA-87 verify failed
 *                         (tampered bytes or wrong chainId)
 *   - `StaleTimestamp`  — signed timestamp fell outside the replay window
 */
export async function verifyResponse(
  requestBytes: Uint8Array,
  rawResponseBytes: Uint8Array,
  responseHeaders: ResponseHeaders,
  opts: VerifyResponseOptions,
): Promise<VerifiedPair> {
  // Fail fast with InvalidChainId before any header parsing.
  validateChainId(opts.chainId);
  const signed = readSignedHeaders(responseHeaders);
  const key = { pubkey: opts.pubkey, pubkeyHash: pubkeyHashOf(opts.pubkey) };
  return verifySigned(requestBytes, rawResponseBytes, signed, key, opts);
}

/** Steps 3 to 6 of {@link verifyResponse} for headers already read. */
export function verifySigned(
  requestBytes: Uint8Array,
  rawResponseBytes: Uint8Array,
  signed: SignedHeaders,
  key: SigningKey,
  opts: SignatureCheckOptions,
): VerifiedPair {
  // The trimmed return value is what gets bound into the pre-image, mirroring the sidecar's
  // boot validation.
  const chainId = validateChainId(opts.chainId);
  const { signature, pubkeyHash, timestampMs, nodeId } = signed;

  const preImage = buildPreImage(chainId, requestBytes, rawResponseBytes, timestampMs);
  const preImageSha256 = sha256(preImage);
  opts.logger?.debug("preimage.computed", { preImageSha256: bytesToHex(preImageSha256) });

  const ok = pubkeyHash === key.pubkeyHash && verifyMldsa(signature, preImage, key.pubkey);
  opts.logger?.debug("signature.checked", { ok });
  if (!ok) {
    throw new BadSignature({ pubkeyHash, expectedPubkeyHash: key.pubkeyHash, preImageSha256 });
  }

  // Done AFTER signature verify: a tampered timestamp would have failed the signature.
  const replayWindowMs = opts.replayWindowMs ?? DEFAULT_REPLAY_WINDOW_MS;
  const nowMs = opts.nowMs ?? BigInt(Date.now());
  const skewMs = timestampMs - nowMs;
  const isWithinWindow = (skewMs < 0n ? -skewMs : skewMs) <= BigInt(replayWindowMs);

  opts.logger?.debug("timestamp.checked", {
    timestampMs: timestampMs.toString(),
    nowMs: nowMs.toString(),
    skewMs: skewMs.toString(),
    replayWindowMs,
    withinWindow: isWithinWindow,
  });

  if (!isWithinWindow) {
    throw new StaleTimestamp({
      observedMs: timestampMs,
      nowMs,
      skewMs,
      allowedWindowMs: replayWindowMs,
    });
  }

  // Omit nodeId entirely when absent (exactOptionalPropertyTypes).
  return {
    responseBytes: rawResponseBytes,
    ...(nodeId === undefined ? {} : { nodeId }),
    verification: { pubkeyHash, timestampMs, preImageSha256 },
  };
}
