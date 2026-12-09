// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Test node signing key material and response signer.

import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { ml_kem768_x25519 } from "@noble/post-quantum/hybrid.js";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { CHAIN_ID } from "./fixtures";

export { bytesToHex as toHex } from "@noble/hashes/utils.js";

// Seed of the open-mode signer: signResponse and attestationStub default to it.
export const TEST_SEED = new Uint8Array(32).fill(0x42);

export interface SignOptions {
  seed?: Uint8Array | undefined;
  timestampMs?: bigint | number | undefined;
  /** Replaces the `vRPC-Pubkey-MLDSA` value. */
  pubkeyHash?: string | undefined;
  nodeId?: string | undefined;
  /** `false` sends only the Ed25519 headers, as a sidecar older than 0.6.0. Default `true`. */
  mldsa?: boolean | undefined;
}

const utf8 = new TextEncoder();
const MLDSA_KEY_INFO = utf8.encode("vRPC ML-DSA-87 signing key v1");
const XWING_KEY_INFO = utf8.encode("vRPC X-Wing decapsulation key v1");

/** The keys a sidecar derives from its 32-byte seed. */
export interface NodeKeys {
  /** The legacy Ed25519 key of `vRPC-Pubkey`. */
  ed25519Pubkey: Uint8Array;
  /** ML-DSA-87: `xi = HKDF-SHA256(seed, info "vRPC ML-DSA-87 signing key v1")`, then KeyGen. */
  mldsa: { publicKey: Uint8Array; secretKey: Uint8Array };
  /** `vRPC-Pubkey-MLDSA`: `0x` + SHA-256 of the ML-DSA-87 public key. */
  pubkeyHash: string;
  /** X-Wing: the 32-byte private key is HKDF-SHA256(seed, info "vRPC X-Wing decapsulation key v1"). */
  xwing: { publicKey: Uint8Array; secretKey: Uint8Array };
}

const keysBySeed = new Map<string, NodeKeys>();

export function nodeKeys(seed: Uint8Array = TEST_SEED): NodeKeys {
  const id = bytesToHex(seed);
  let keys = keysBySeed.get(id);
  if (keys === undefined) {
    const mldsa = ml_dsa87.keygen(hkdf(sha256, seed, undefined, MLDSA_KEY_INFO, 32));
    const xwingSecret = hkdf(sha256, seed, undefined, XWING_KEY_INFO, 32);
    keys = {
      ed25519Pubkey: ed25519.getPublicKey(seed),
      mldsa,
      pubkeyHash: `0x${bytesToHex(sha256(mldsa.publicKey))}`,
      xwing: { publicKey: ml_kem768_x25519.keygen(xwingSecret).publicKey, secretKey: xwingSecret },
    };
    keysBySeed.set(id, keys);
  }
  return keys;
}

export const TEST_PUBKEY_HASH = nodeKeys(TEST_SEED).pubkeyHash;

/** Standard base64 of a deterministic ML-DSA-87 signature over `message`, as the sidecar sends it. */
function mldsaSignatureBase64(message: Uint8Array, seed: Uint8Array = TEST_SEED): string {
  return toBase64(ml_dsa87.sign(message, nodeKeys(seed).mldsa.secretKey, { extraEntropy: false }));
}

export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** The 104-byte pre-image the sidecar signs. */
function preImageOf(
  chainId: string,
  request: Uint8Array,
  response: Uint8Array,
  timestampMs: bigint,
): Uint8Array {
  const timestampBytes = new Uint8Array(8);
  new DataView(timestampBytes.buffer).setBigUint64(0, timestampMs, true);
  return concatBytes(
    sha256(utf8.encode(chainId)),
    sha256(request),
    sha256(response),
    timestampBytes,
  );
}

// vRPC-* headers over the 104-byte pre-image, built here rather than by core: the ML-DSA-87
// headers and the legacy Ed25519 ones, as sidecar 0.6.0 sends them.
export function signResponse(
  chainId: string,
  request: Uint8Array,
  response: Uint8Array,
  options: SignOptions = {},
): Record<string, string> {
  const seed = options.seed ?? TEST_SEED;
  const keys = nodeKeys(seed);
  const timestamp = BigInt(options.timestampMs ?? Date.now());
  const preImage = preImageOf(chainId, request, response, timestamp);
  return {
    "vRPC-Signature": `0x${bytesToHex(ed25519.sign(preImage, seed))}`,
    "vRPC-Timestamp": timestamp.toString(),
    "vRPC-Pubkey": `0x${bytesToHex(keys.ed25519Pubkey)}`,
    ...(options.mldsa === false
      ? {}
      : {
          "vRPC-Signature-MLDSA": mldsaSignatureBase64(preImage, seed),
          "vRPC-Pubkey-MLDSA": options.pubkeyHash ?? keys.pubkeyHash,
        }),
    ...(options.nodeId === undefined ? {} : { "vRPC-NodeId": options.nodeId }),
  };
}

// Long past: a response signed at it verifies only under a replay window wider than the default.
export const FIXTURE_TIMESTAMP_MS = 1_700_000_000_000n;
// Replay window wide enough for responses signed at FIXTURE_TIMESTAMP_MS.
export const WIDE_WINDOW = Number.MAX_SAFE_INTEGER;

// JSON content type plus signResponse headers, signed at FIXTURE_TIMESTAMP_MS by default.
export function signedJsonHeaders(
  chainId: string,
  request: Uint8Array,
  response: Uint8Array,
  options: SignOptions = {},
): Record<string, string> {
  return {
    "content-type": "application/json",
    ...signResponse(chainId, request, response, {
      ...options,
      timestampMs: options.timestampMs ?? FIXTURE_TIMESTAMP_MS,
    }),
  };
}

export interface SignedAnswerOptions {
  /** Only `content-type`, without the `vRPC-*` headers. */
  unsigned?: boolean | undefined;
  /** Changes a digit of the body after signing. */
  tamper?: boolean | undefined;
  /** Chain id bound into the signature; default `CHAIN_ID`. */
  signingChainId?: string | undefined;
  status?: number | undefined;
  nodeId?: string | undefined;
  /** `false` sends only the Ed25519 headers, as a sidecar older than 0.6.0. Default `true`. */
  mldsa?: boolean | undefined;
}

// `responseBody` as an open-mode node answers `request`, with signedJsonHeaders.
export function signedAnswer(
  request: Uint8Array,
  responseBody: string,
  options: SignedAnswerOptions = {},
): { status: number; headers: Record<string, string>; body: Uint8Array<ArrayBuffer> } {
  const body = utf8.encode(responseBody);
  const headers = options.unsigned
    ? { "content-type": "application/json" }
    : signedJsonHeaders(options.signingChainId ?? CHAIN_ID, request, body, {
        nodeId: options.nodeId,
        mldsa: options.mldsa,
      });
  return {
    status: options.status ?? 200,
    headers,
    body: options.tamper ? flipFirstDigit(body) : body,
  };
}

// A copy of `bytes` with its first ASCII digit changed, so it stays valid JSON.
export function flipFirstDigit(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(bytes);
  for (const [i, b] of out.entries()) {
    if (b >= 0x30 && b <= 0x39) {
      out[i] = b === 0x39 ? 0x30 : b + 1;
      break;
    }
  }
  return out;
}
