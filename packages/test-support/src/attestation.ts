// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Sidecar `/attestation` answers and a fetch stub serving them.

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { mldsaKeyPair, TEST_SEED } from "./sign";

export interface AttestationOptions {
  seed?: Uint8Array | undefined;
  appCompose?: string | undefined;
  /** Report data version of the answer: 2 binds both keys. Default 1. */
  reportDataVersion?: 1 | 2 | undefined;
  /** A sidecar without ML-DSA-65 support: no `mldsaPubkey` or `reportDataVersion`, version 1 report data. */
  legacy?: boolean | undefined;
}

const REPORT_DATA_V2_TAG = new TextEncoder().encode("vRPC-REPORTDATA-v2");

/** `sha256("vRPC-REPORTDATA-v2" || ed25519_pk || mldsa65_pk)` as bare hex. */
export function reportDataV2Hex(ed25519PubkeyHex: string, mldsaPubkey: Uint8Array): string {
  const ed25519Pubkey = hexToBytes(ed25519PubkeyHex.replace(/^0x/, ""));
  return bytesToHex(sha256(concatBytes(REPORT_DATA_V2_TAG, ed25519Pubkey, mldsaPubkey)));
}

// JSON body binding the seed's keys and the nonce; appCompose also sets its composeHash.
export function attestationBody(nonceHex: string, options: AttestationOptions = {}): string {
  const seed = options.seed ?? TEST_SEED;
  const pubkey = bytesToHex(ed25519.getPublicKey(seed));
  const appCompose = options.appCompose;
  const legacy = options.legacy === true;
  const version = legacy ? 1 : (options.reportDataVersion ?? 1);
  const mldsaPubkey = legacy ? undefined : mldsaKeyPair(seed).publicKey;
  const boundKey =
    version === 2 && mldsaPubkey !== undefined ? reportDataV2Hex(pubkey, mldsaPubkey) : pubkey;
  return JSON.stringify({
    quote: { quote: "00", event_log: "00", report_data: `${boundKey}${nonceHex}`, vm_config: "" },
    pubkey: `0x${pubkey}`,
    composeHash:
      appCompose === undefined
        ? "deadbeef"
        : bytesToHex(sha256(new TextEncoder().encode(appCompose))),
    ...(appCompose === undefined ? {} : { app_compose: appCompose }),
    ...(mldsaPubkey === undefined
      ? {}
      : { mldsaPubkey: `0x${bytesToHex(mldsaPubkey)}`, reportDataVersion: version }),
  });
}

/** The report data version a sidecar answers a request for: 2 when the URL carries `v=2`. */
export function requestedVersion(url: string): 1 | 2 {
  return new URL(url).searchParams.get("v") === "2" ? 2 : 1;
}

// 200 answer echoing the `nonce` query parameter of url, at the version it asks for unless set.
export function attestationAnswer(url: string, options: AttestationOptions = {}): Response {
  const nonceHex = new URL(url).searchParams.get("nonce") ?? "";
  const reportDataVersion = options.reportDataVersion ?? requestedVersion(url);
  return new Response(attestationBody(nonceHex, { ...options, reportDataVersion }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });
}

export interface AttestationStub {
  readonly fetch: typeof fetch;
  readonly urls: string[];
  seed: Uint8Array;
  failNext: number | undefined;
  /** Answers as a sidecar without ML-DSA-65 support. */
  legacy: boolean;
}

// fetch answering only `/attestation`; failNext answers once with that status.
export function attestationStub(): AttestationStub {
  const urls: string[] = [];
  const stub: AttestationStub = {
    fetch: (async (input: string | URL | Request) => {
      const url = input instanceof Request ? input.url : String(input);
      if (!url.includes("/attestation")) throw new Error(`unexpected fetch: ${url}`);
      urls.push(url);
      const status = stub.failNext;
      if (status !== undefined) {
        stub.failNext = undefined;
        return new Response("internal error", {
          status,
          headers: { "content-type": "text/plain" },
        });
      }
      return attestationAnswer(url, { seed: stub.seed, legacy: stub.legacy });
    }) as typeof fetch,
    urls,
    seed: TEST_SEED,
    failNext: undefined,
    legacy: false,
  };
  return stub;
}
