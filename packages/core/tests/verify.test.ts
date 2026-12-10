import {
  nodeKeys,
  rejectionOf,
  signResponse,
  TEST_PUBKEY_HASH,
  TEST_SEED,
  toBase64,
} from "@w3tech.io/vrpc-test-support";
import { describe, expect, test } from "vitest";

import {
  BadSignature,
  InvalidChainId,
  MalformedHeader,
  MissingHeader,
  StaleTimestamp,
} from "../src/errors";
import { isSignedVrpcResponse, type ResponseHeaders, verifyResponse } from "../src/verify";

const CHAIN_ID = "1";
const PUBKEY = nodeKeys(TEST_SEED).mldsa.publicKey;
const OTHER_SEED = new Uint8Array(32).fill(0x07);

interface SignedTriple {
  requestBytes: Uint8Array;
  responseBytes: Uint8Array;
  headers: Record<string, string>;
}

/**
 * Sign a (request, response) pair with TEST_SEED over the canonical 104-byte
 * pre-image and emit the matching `vRPC-*` headers. No fetch — drives
 * `verifyResponse` directly.
 */
function signTriple(
  request: string,
  response: string,
  timestampMs: bigint,
  opts: { signingChainId?: string; nodeId?: string; seed?: Uint8Array; pubkeyHash?: string } = {},
): SignedTriple {
  const requestBytes = new TextEncoder().encode(request);
  const responseBytes = new TextEncoder().encode(response);
  const headers = signResponse(opts.signingChainId ?? CHAIN_ID, requestBytes, responseBytes, {
    timestampMs,
    nodeId: opts.nodeId,
    seed: opts.seed,
    pubkeyHash: opts.pubkeyHash,
  });
  return { requestBytes, responseBytes, headers };
}

function verify(t: SignedTriple, nowMs: bigint, pubkey: Uint8Array = PUBKEY) {
  return verifyResponse(t.requestBytes, t.responseBytes, t.headers, {
    chainId: CHAIN_ID,
    pubkey,
    nowMs,
  });
}

const REQUEST = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] });
const RESPONSE = JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x12345" });

describe("verifyResponse", () => {
  test("happyPathReturnsVerifiedPair", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    const pair = await verify(t, nowMs);
    expect(pair.responseBytes).toBeInstanceOf(Uint8Array);
    expect(pair.responseBytes.length).toBe(t.responseBytes.length);
    expect(pair.verification.pubkeyHash).toBe(TEST_PUBKEY_HASH);
    expect(pair.verification.timestampMs).toBe(nowMs);
    expect(pair.verification.preImageSha256.length).toBe(32);
  });

  test("the Ed25519 headers are ignored", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    t.headers["vRPC-Signature"] = `0x${"00".repeat(64)}`;
    t.headers["vRPC-Pubkey"] = "garbage";
    await expect(verify(t, nowMs)).resolves.toBeDefined();
    delete t.headers["vRPC-Signature"];
    delete t.headers["vRPC-Pubkey"];
    await expect(verify(t, nowMs)).resolves.toBeDefined();
  });

  test("tamperedResponseBytesThrowBadSignature", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    const tampered = new TextEncoder().encode(RESPONSE.replace("0x12345", "0x12346"));
    const caught = await rejectionOf(
      verifyResponse(t.requestBytes, tampered, t.headers, {
        chainId: CHAIN_ID,
        pubkey: PUBKEY,
        nowMs,
      }),
    );
    expect(caught).toBeInstanceOf(BadSignature);
    const bad = caught as BadSignature;
    expect(bad.pubkeyHash).toBe(TEST_PUBKEY_HASH);
    expect(bad.expectedPubkeyHash).toBe(TEST_PUBKEY_HASH);
    expect(bad.preImageSha256.length).toBe(32);
    expect(bad.message).toContain("ML-DSA-87 signature verification failed");
  });

  test("a tampered request fails", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    t.requestBytes = new TextEncoder().encode(REQUEST.replace('"id":1', '"id":2'));
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(BadSignature);
  });

  test("chainIdMismatchThrowsBadSignature", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs, { signingChainId: "2" });
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(BadSignature);
  });

  test("invalidChainIdThrowsAtEntry", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    delete t.headers["vRPC-Signature-MLDSA"];
    await expect(
      verifyResponse(t.requestBytes, t.responseBytes, t.headers, {
        chainId: "has space",
        pubkey: PUBKEY,
        nowMs,
      }),
    ).rejects.toBeInstanceOf(InvalidChainId);
  });

  test("a key other than the one vRPC-Pubkey-MLDSA names is BadSignature", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    const other = nodeKeys(OTHER_SEED);
    const caught = await rejectionOf(verify(t, nowMs, other.mldsa.publicKey));
    expect(caught).toBeInstanceOf(BadSignature);
    const bad = caught as BadSignature;
    expect(bad.pubkeyHash).toBe(TEST_PUBKEY_HASH);
    expect(bad.expectedPubkeyHash).toBe(other.pubkeyHash);
    expect(bad.message).toContain("does not name the attested key");
  });

  test("a signature by another key under the attested key's identifier is BadSignature", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs, {
      seed: OTHER_SEED,
      pubkeyHash: TEST_PUBKEY_HASH,
    });
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(BadSignature);
  });

  test("a well-formed signature that is not the node's is BadSignature", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    t.headers["vRPC-Signature-MLDSA"] = toBase64(new Uint8Array(4627));
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(BadSignature);
  });

  test("a response of a sidecar older than 0.6.0 is MissingHeader naming the cause", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    delete t.headers["vRPC-Signature-MLDSA"];
    delete t.headers["vRPC-Pubkey-MLDSA"];
    const caught = await rejectionOf(verify(t, nowMs));
    expect(caught).toBeInstanceOf(MissingHeader);
    const missing = caught as MissingHeader;
    expect(missing.headerName).toBe("vRPC-Signature-MLDSA");
    expect(missing.message).toContain("does not serve ML-DSA-87 signatures");
    expect(missing.message).toContain("0.6.0");
    expect(missing.message).not.toMatch(/postQuantum|post-quantum|disable/i);
  });

  test.each(["vRPC-Pubkey-MLDSA", "vRPC-Timestamp"])(
    "a missing %s is MissingHeader",
    async (name) => {
      const nowMs = BigInt(Date.now());
      const t = signTriple(REQUEST, RESPONSE, nowMs);
      delete t.headers[name];
      const caught = await rejectionOf(verify(t, nowMs));
      expect(caught).toBeInstanceOf(MissingHeader);
      expect((caught as MissingHeader).headerName).toBe(name);
    },
  );

  const twice = (v: string) => `${v}, ${v}`;
  const mlDsa65Length = () => toBase64(new Uint8Array(3309));
  test.each([
    { label: "a short vRPC-Signature-MLDSA", name: "vRPC-Signature-MLDSA", value: () => "AAAA" },
    {
      label: "a vRPC-Signature-MLDSA of another length",
      name: "vRPC-Signature-MLDSA",
      value: mlDsa65Length,
    },
    {
      label: "a vRPC-Signature-MLDSA without padding",
      name: "vRPC-Signature-MLDSA",
      value: (v: string) => v.slice(0, -2),
    },
    {
      label: "a vRPC-Signature-MLDSA in base64url",
      name: "vRPC-Signature-MLDSA",
      value: (v: string) => `-_${v.slice(2)}`,
    },
    {
      label: "a vRPC-Signature-MLDSA with nonzero pad bits",
      name: "vRPC-Signature-MLDSA",
      value: (v: string) => `${v.slice(0, -3)}B==`,
    },
    {
      label: "a vRPC-Signature-MLDSA as 0x hex",
      name: "vRPC-Signature-MLDSA",
      value: () => `0x${"ab".repeat(4627)}`,
    },
    { label: "a short vRPC-Pubkey-MLDSA", name: "vRPC-Pubkey-MLDSA", value: () => "0xdeadbeef" },
    {
      label: "an uppercase vRPC-Pubkey-MLDSA",
      name: "vRPC-Pubkey-MLDSA",
      value: (v: string) => v.toUpperCase().replace("0X", "0x"),
    },
    { label: "a non-numeric vRPC-Timestamp", name: "vRPC-Timestamp", value: () => "nope" },
    {
      label: "a vRPC-Timestamp above u64",
      name: "vRPC-Timestamp",
      value: () => (1n << 64n).toString(),
    },
    { label: "a repeated vRPC-Signature-MLDSA", name: "vRPC-Signature-MLDSA", value: twice },
    { label: "a repeated vRPC-Pubkey-MLDSA", name: "vRPC-Pubkey-MLDSA", value: twice },
    { label: "a repeated vRPC-Timestamp", name: "vRPC-Timestamp", value: twice },
    { label: "a repeated vRPC-NodeId", name: "vRPC-NodeId", value: () => "n1, n2" },
    { label: "an empty vRPC-NodeId", name: "vRPC-NodeId", value: () => "" },
  ])("$label throws MalformedHeader", async ({ name, value }) => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs, { nodeId: "n1" });
    t.headers[name] = value(t.headers[name] ?? "");
    const caught = await rejectionOf(verify(t, nowMs));
    expect(caught).toBeInstanceOf(MalformedHeader);
    expect((caught as MalformedHeader).headerName).toBe(name);
    expect((caught as MalformedHeader).message.length).toBeLessThan(400);
  });

  test("timestampAtU64MaxIsNotMalformed", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    t.headers["vRPC-Timestamp"] = ((1n << 64n) - 1n).toString();
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(BadSignature);
  });

  test("staleTimestampPastThrowsStaleTimestamp", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs - 120_000n);
    const caught = await rejectionOf(verify(t, nowMs));
    expect(caught).toBeInstanceOf(StaleTimestamp);
    const stale = caught as StaleTimestamp;
    expect(stale.skewMs).toBe(-120_000n);
    expect(stale.allowedWindowMs).toBe(60_000);
  });

  test("staleTimestampFutureThrowsStaleTimestamp", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs + 120_000n);
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(StaleTimestamp);
  });

  test("a stale timestamp with a bad signature is BadSignature", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs - 120_000n);
    t.responseBytes = new TextEncoder().encode(RESPONSE.replace("0x12345", "0x12346"));
    await expect(verify(t, nowMs)).rejects.toBeInstanceOf(BadSignature);
  });

  test("replayWindowZeroRejectsAnythingButExactMatch", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs - 1n);
    await expect(
      verifyResponse(t.requestBytes, t.responseBytes, t.headers, {
        chainId: CHAIN_ID,
        pubkey: PUBKEY,
        nowMs,
        replayWindowMs: 0,
      }),
    ).rejects.toBeInstanceOf(StaleTimestamp);
  });

  test("replayWindowZeroAcceptsExactMatch", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    const pair = await verifyResponse(t.requestBytes, t.responseBytes, t.headers, {
      chainId: CHAIN_ID,
      pubkey: PUBKEY,
      nowMs,
      replayWindowMs: 0,
    });
    expect(pair.verification.timestampMs).toBe(nowMs);
  });

  test("caseInsensitiveHeadersYieldIdenticalResults", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    const lower = Object.fromEntries(
      Object.entries(t.headers).map(([k, v]) => [k.toLowerCase(), v]),
    );
    const upper = Object.fromEntries(
      Object.entries(t.headers).map(([k, v]) => [k.toUpperCase(), v]),
    );
    const viaHeaders = new Headers(t.headers);
    const results = await Promise.all(
      [lower, upper, viaHeaders].map((headers) =>
        verifyResponse(t.requestBytes, t.responseBytes, headers, {
          chainId: CHAIN_ID,
          pubkey: PUBKEY,
          nowMs,
        }),
      ),
    );
    for (const pair of results) {
      expect(pair.verification.pubkeyHash).toBe(TEST_PUBKEY_HASH);
    }
  });

  test("nodeIdCapturedWhenHeaderPresent", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs, { nodeId: "node-7" });
    const pair = await verify(t, nowMs);
    expect(pair.nodeId).toBe("node-7");
  });

  test("nodeIdOmittedWhenHeaderAbsent", async () => {
    const nowMs = BigInt(Date.now());
    const t = signTriple(REQUEST, RESPONSE, nowMs);
    const pair = await verify(t, nowMs);
    expect("nodeId" in pair).toBe(false);
  });
});

describe("header objects whose get returns undefined on a miss", () => {
  const undefinedOnMiss = (values: Record<string, string>): ResponseHeaders =>
    ({ get: (name: string) => values[name.toLowerCase()] }) as unknown as ResponseHeaders;

  test("isSignedVrpcResponse is false for an unsigned response and true for a signed one", () => {
    expect(isSignedVrpcResponse(undefinedOnMiss({}))).toBe(false);
    expect(isSignedVrpcResponse(undefinedOnMiss({ "vrpc-signature-mldsa": "x" }))).toBe(true);
  });

  test("isSignedVrpcResponse counts the Ed25519 signature of an older sidecar", () => {
    expect(isSignedVrpcResponse(undefinedOnMiss({ "vrpc-signature": "0x00" }))).toBe(true);
  });

  test("an absent vRPC-Signature-MLDSA is MissingHeader", async () => {
    const caught = await rejectionOf(
      verifyResponse(new Uint8Array(), new Uint8Array(), undefinedOnMiss({}), {
        chainId: CHAIN_ID,
        pubkey: PUBKEY,
      }),
    );
    expect(caught).toBeInstanceOf(MissingHeader);
    expect((caught as MissingHeader).headerName).toBe("vRPC-Signature-MLDSA");
  });
});
