// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// ML-DSA-87 (FIPS 204) response signatures and the version 2 attestation binding of the node's
// ML-DSA-87 signing key and X-Wing encryption key.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";

export const MLDSA87_PUBKEY_BYTES = 2592;
export const MLDSA87_SIGNATURE_BYTES = 4627;
export const XWING_PUBKEY_BYTES = 1216;

const REPORT_DATA_V2_TAG = new TextEncoder().encode("vRPC-REPORTDATA-v2");

/** A node's attested ML-DSA-87 key and its `vRPC-Pubkey-MLDSA` identifier. */
export interface SigningKey {
  /** The 2592-byte ML-DSA-87 public key. */
  readonly pubkey: Uint8Array;
  /** `0x` + 64 lowercase hex chars: SHA-256 of `pubkey`. */
  readonly pubkeyHash: string;
}

/** `0x` + SHA-256 of an ML-DSA-87 public key, the form of `vRPC-Pubkey-MLDSA`. */
export function pubkeyHashOf(pubkey: Uint8Array): string {
  return `0x${bytesToHex(sha256(pubkey))}`;
}

/** ML-DSA-87 verify with an empty context; any failure, a wrong length included, is `false`. */
export function verifyMldsa(
  signature: Uint8Array,
  message: Uint8Array,
  pubkey: Uint8Array,
): boolean {
  try {
    return ml_dsa87.verify(signature, message, pubkey);
  } catch {
    return false;
  }
}

/**
 * Report data `[0..32]` of a version 2 attestation,
 * `sha256(utf8("vRPC-REPORTDATA-v2") || mldsa_pubkey || xwing_pubkey)`, as `0x` + 64 lowercase hex chars.
 */
export function reportDataV2Binding(mldsaPubkey: Uint8Array, xwingPubkey: Uint8Array): string {
  return `0x${bytesToHex(sha256(concatBytes(REPORT_DATA_V2_TAG, mldsaPubkey, xwingPubkey)))}`;
}
