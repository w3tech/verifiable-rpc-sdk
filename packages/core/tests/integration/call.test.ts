// Integration tests for the signed-call wire contract against a live sidecar
// backed by the dstack simulator and an echo JSON-RPC upstream. Drives
// `verifyResponse` over raw fetched bytes plus the standalone `fetchAttestation`
// helper.

import { hexToBytes } from "@noble/hashes/utils.js";
import { CHAIN_ID } from "@w3tech.io/vrpc-test-support";
import {
  INTEROP_SKIP_MESSAGE,
  type Interop,
  integrationEnabled,
  spawnInterop,
} from "@w3tech.io/vrpc-test-support/interop";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { fetchAttestation, type VerifiedPair, verifyResponse } from "../../src/index";
import { pubkeyHashOf } from "../../src/post-quantum";

if (!integrationEnabled) {
  console.log(INTEROP_SKIP_MESSAGE);
}

const d = integrationEnabled ? describe : describe.skip;

// Auto-incrementing JSON-RPC id: consecutive calls must send distinct request
// bytes so their pre-images (and deterministic ML-DSA-87 signatures) always
// differ, even when two loopback round-trips land in the same millisecond.
let nextId = 1;

/** POST a JSON-RPC envelope to the sidecar and return the raw wire triple. */
async function rpcCall(
  url: string,
  method: string,
  params: unknown[],
): Promise<{ requestBytes: Uint8Array; responseBytes: Uint8Array; headers: Headers }> {
  const requestBytes = new TextEncoder().encode(
    JSON.stringify({ jsonrpc: "2.0", id: nextId++, method, params }),
  );
  const res = await fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: requestBytes,
  });
  const responseBytes = new Uint8Array(await res.arrayBuffer());
  return { requestBytes, responseBytes, headers: res.headers };
}

/** Fetch + verify one `eth_blockNumber` call, returning the verified pair and raw bytes. */
async function verifiedBlockNumber(
  url: string,
): Promise<{ pair: VerifiedPair; responseBytes: Uint8Array; headers: Headers }> {
  const { requestBytes, responseBytes, headers } = await rpcCall(url, "eth_blockNumber", []);
  const pair = await verifyResponse(requestBytes, responseBytes, headers, {
    chainId: CHAIN_ID,
    pubkey: await attestedKey(url),
  });
  return { pair, responseBytes, headers };
}

/** The ML-DSA-87 key of the sidecar's version 2 attestation (quote not verified here). */
async function attestedKey(url: string): Promise<Uint8Array> {
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const att = await fetchAttestation({ attestationUrl: `${url}/attestation`, nonce });
  return hexToBytes(att.pubkey.slice(2));
}

d("integration: call", () => {
  let env: Interop | undefined;
  let sidecar: Interop["sidecar"] | undefined;

  beforeAll(async () => {
    env = await spawnInterop();
    sidecar = env.sidecar;
  }, 60_000);

  afterAll(() => env?.kill());

  it("eth_blockNumber over the live wire verifies with a valid signature", async () => {
    if (!sidecar) throw new Error("sidecar not initialised");

    const { pair, responseBytes } = await verifiedBlockNumber(sidecar.url);

    // Nothing parses JSON-RPC anymore — decode the verified bytes manually.
    const body = JSON.parse(new TextDecoder().decode(responseBytes)) as { result: string };
    expect(body.result).toBe("0x1234");

    expect(pair.verification.pubkeyHash).toMatch(/^0x[0-9a-f]{64}$/);
    expect(pair.verification.preImageSha256.length).toBe(32);

    const nowMs = BigInt(Date.now());
    expect(pair.verification.timestampMs > 0n).toBe(true);
    // Sidecar timestamp must be within the last 60s of the local clock.
    const skew = nowMs - pair.verification.timestampMs;
    expect(skew >= -60_000n && skew <= 60_000n).toBe(true);
  });

  it("call's pubkey matches fetchAttestation pubkey (cross-endpoint consistency)", async () => {
    if (!sidecar) throw new Error("sidecar not initialised");

    const { pair } = await verifiedBlockNumber(sidecar.url);
    const nonce = new Uint8Array(32).fill(0x42);
    const att = await fetchAttestation({ attestationUrl: `${sidecar.url}/attestation`, nonce });
    // The same TDX-attested keypair signs call responses and is reported by
    // `/attestation`. If these ever diverge the sidecar is broken — either it
    // rotates keys mid-flight, or one of the two endpoints reads from a stale
    // cache.
    expect(pubkeyHashOf(hexToBytes(att.pubkey.slice(2)))).toBe(pair.verification.pubkeyHash);
  });

  it("multiple consecutive calls each produce fresh signatures", async () => {
    if (!sidecar) throw new Error("sidecar not initialised");

    const { pair: a, headers: ha } = await verifiedBlockNumber(sidecar.url);
    const { pair: b, headers: hb } = await verifiedBlockNumber(sidecar.url);
    expect(a.verification.pubkeyHash).toBe(b.verification.pubkeyHash);
    // The two requests carry distinct JSON-RPC ids, so their pre-images differ
    // regardless of timestamp resolution. If this ever fires on the same
    // signature, the sidecar signed a stale/cached pre-image.
    expect(ha.get("vRPC-Signature-MLDSA")).not.toBe(hb.get("vRPC-Signature-MLDSA"));
  });
});
