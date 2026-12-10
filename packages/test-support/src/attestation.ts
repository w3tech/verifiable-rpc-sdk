// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Sidecar `/attestation` answers and a fetch stub serving them.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { nodeKeys, TEST_SEED } from "./sign";

export interface AttestationOptions {
  seed?: Uint8Array | undefined;
  appCompose?: string | undefined;
  /**
   * Report data version of the answer. Version 1 binds the Ed25519 key and has no
   * `encryptionPubkey` or `reportDataVersion`, as a sidecar older than 0.6.0 or a gateway that
   * drops the `v` parameter answers. Default: 2 when the URL asks for it.
   */
  reportDataVersion?: 1 | 2 | undefined;
  /** Fields that replace those of the answer after the report data is computed. */
  patch?: Record<string, unknown> | undefined;
}

const REPORT_DATA_V2_TAG = new TextEncoder().encode("vRPC-REPORTDATA-v2");

/** `sha256("vRPC-REPORTDATA-v2" || mldsa_pubkey || xwing_pubkey)` as bare hex. */
export function reportDataV2Hex(mldsaPubkey: Uint8Array, xwingPubkey: Uint8Array): string {
  return bytesToHex(sha256(concatBytes(REPORT_DATA_V2_TAG, mldsaPubkey, xwingPubkey)));
}

// JSON body binding the seed's keys and the nonce; appCompose also sets its composeHash.
export function attestationBody(nonceHex: string, options: AttestationOptions = {}): string {
  const keys = nodeKeys(options.seed ?? TEST_SEED);
  const appCompose = options.appCompose;
  const v2 = (options.reportDataVersion ?? 2) === 2;
  const boundKey = v2
    ? reportDataV2Hex(keys.mldsa.publicKey, keys.xwing.publicKey)
    : bytesToHex(keys.ed25519Pubkey);
  return JSON.stringify({
    quote: { quote: "00", event_log: "00", report_data: `${boundKey}${nonceHex}`, vm_config: "" },
    pubkey: `0x${bytesToHex(v2 ? keys.mldsa.publicKey : keys.ed25519Pubkey)}`,
    ...(v2
      ? { encryptionPubkey: `0x${bytesToHex(keys.xwing.publicKey)}`, reportDataVersion: 2 }
      : {}),
    composeHash:
      appCompose === undefined
        ? "deadbeef"
        : bytesToHex(sha256(new TextEncoder().encode(appCompose))),
    ...(appCompose === undefined ? {} : { app_compose: appCompose }),
    ...options.patch,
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
  /** Answers version 1, as a sidecar older than 0.6.0. */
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
      return attestationAnswer(url, {
        seed: stub.seed,
        ...(stub.legacy ? { reportDataVersion: 1 } : {}),
      });
    }) as typeof fetch,
    urls,
    seed: TEST_SEED,
    failNext: undefined,
    legacy: false,
  };
  return stub;
}
