// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Post-quantum half of the hybrid response signature: the ML-DSA-65 (FIPS 204) signature in
// `vRPC-Signature-MLDSA65`, over the same 104-byte pre-image as Ed25519, and the version 2
// attestation binding that ties the node's ML-DSA-65 key to its TDX quote.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import { AttestationFailed, PostQuantumSignatureFailed } from "./errors";
import type { Logger } from "./logger";
import { getHeader, type ResponseHeaders } from "./verify";

const MLDSA65_SIGNATURE_HEADER = "vRPC-Signature-MLDSA65";
const MLDSA65_SIGNATURE_BYTES = 3309;
const REPORT_DATA_V2_TAG = new TextEncoder().encode("vRPC-REPORTDATA-v2");
// RFC 4648 section 4, padding required.
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const MLDSA65_PUBKEY_RE = /^0x[0-9a-fA-F]{3904}$/;

/** How to talk to a node that does not serve the post-quantum contract. */
const OPT_OUT = "set postQuantum: false (vrpc-proxy: --no-post-quantum) to accept Ed25519 only";

/** Query parameter of `/attestation` that asks for the version 2 report data. */
export const REPORT_DATA_V2_QUERY = "v=2";

/**
 * Reads the ML-DSA-65 signature of a response whose Ed25519 signature by `pubkeyHex` verified.
 * Throws `PostQuantumSignatureFailed` `"missing"` or `"malformed"`.
 */
export function readPostQuantumSignature(headers: ResponseHeaders, pubkeyHex: string): Uint8Array {
  const value = getHeader(headers, MLDSA65_SIGNATURE_HEADER);
  if (value === null) {
    throw new PostQuantumSignatureFailed(
      "missing",
      `the response has no ${MLDSA65_SIGNATURE_HEADER} header: the node's sidecar does not sign with ML-DSA-65, or the header was removed on the way; ${OPT_OUT}`,
      pubkeyHex,
    );
  }
  if (!BASE64_RE.test(value)) {
    throw new PostQuantumSignatureFailed(
      "malformed",
      `${MLDSA65_SIGNATURE_HEADER} is not standard base64`,
      pubkeyHex,
    );
  }
  const signature = Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  if (signature.length !== MLDSA65_SIGNATURE_BYTES) {
    throw new PostQuantumSignatureFailed(
      "malformed",
      `${MLDSA65_SIGNATURE_HEADER} decodes to ${signature.length} bytes, expected ${MLDSA65_SIGNATURE_BYTES}`,
      pubkeyHex,
    );
  }
  return signature;
}

/**
 * Verifies the ML-DSA-65 signature (empty context) over the pre-image with the attested key;
 * throws `PostQuantumSignatureFailed` `"invalid"`. No key verifies nothing.
 */
export function verifyPostQuantumSignature(
  signature: Uint8Array,
  preImage: Uint8Array,
  mldsaPubkey: Uint8Array | undefined,
  pubkeyHex: string,
  logger: Logger | undefined,
): void {
  let ok = false;
  if (mldsaPubkey !== undefined) {
    try {
      ok = ml_dsa65.verify(signature, preImage, mldsaPubkey);
    } catch {
      // a key or signature of the wrong length is a failed check
    }
  }
  logger?.debug("signature.mldsa65.checked", { ok });
  if (!ok) {
    throw new PostQuantumSignatureFailed(
      "invalid",
      "the signature does not verify against the node's attested ML-DSA-65 key",
      pubkeyHex,
    );
  }
}

/**
 * The ML-DSA-65 key of a version 2 attestation answer. Throws `AttestationFailed`
 * `"report-data-version"` for any other version and `"malformed"` for a bad key.
 */
export function attestedPostQuantumKey(answer: Record<string, unknown>): Uint8Array {
  const version = answer.reportDataVersion;
  if (version !== 2) {
    const got =
      version === undefined
        ? "the answer has no reportDataVersion"
        : `expected reportDataVersion 2, got ${typeof version === "number" ? version : typeof version}`;
    throw new AttestationFailed(
      "report-data-version",
      `${got}: the node's sidecar or gateway does not serve /attestation?${REPORT_DATA_V2_QUERY}; ${OPT_OUT}`,
    );
  }
  const key = answer.mldsaPubkey;
  if (typeof key !== "string" || !MLDSA65_PUBKEY_RE.test(key)) {
    throw new AttestationFailed("malformed", "mldsaPubkey must be 0x + 3904 hex chars");
  }
  return hexToBytes(key.slice(2));
}

/**
 * Report data `[0..32]` of a version 2 attestation:
 * `sha256(utf8("vRPC-REPORTDATA-v2") || ed25519_pk || mldsa65_pk)`, as `0x` + 64 lowercase hex chars.
 */
export function reportDataV2Binding(pubkeyHex: string, mldsaPubkey: Uint8Array): string {
  const ed25519Pubkey = hexToBytes(pubkeyHex.slice(2));
  return `0x${bytesToHex(sha256(concatBytes(REPORT_DATA_V2_TAG, ed25519Pubkey, mldsaPubkey)))}`;
}
