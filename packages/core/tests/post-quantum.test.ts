// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// ML-DSA-87 response signatures and the version 2 attestation that binds the node's ML-DSA-87 and
// X-Wing keys: the sidecar's own vector, then TrustedVerifier and ConfidentialClient end to end.

import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import {
  attestationAnswer,
  CHAIN_ID,
  createTestNode,
  isGet,
  jsonRpcCall,
  mockHardwareVerifier,
  NODE_ID,
  nodeKeys,
  rejectionOf,
  signResponse,
  TEST_PUBKEY_HASH,
  TEST_SEED,
} from "@w3tech.io/vrpc-test-support";
import vector from "@w3tech.io/vrpc-test-support/vectors/sidecar-mldsa87.json";
import { describe, expect, test } from "vitest";
import {
  AttestationFailed,
  BadSignature,
  ConfidentialSignerMismatch,
  MissingHeader,
} from "../src/errors";
import { pubkeyHashOf, reportDataV2Binding } from "../src/post-quantum";
import { TrustedVerifier } from "../src/trusted-verifier";
import { verifyResponse } from "../src/verify";
import { clientFor } from "./support/confidential";

const ATTESTATION_URL = "https://rpc.example/eth_vrpc/attestation";
const utf8 = new TextEncoder();
const REQUEST = utf8.encode('{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}');
const RESPONSE = utf8.encode('{"jsonrpc":"2.0","id":1,"result":"0x12345"}');
const OTHER_SEED = new Uint8Array(32).fill(9);

type Patch = Record<string, unknown> | ((url: string) => Response);

/** fetch serving `/attestation` for `seed`, recording each URL; `patch` changes the answer. */
function attestationFetch(seed = TEST_SEED, patch?: Patch) {
  const urls: string[] = [];
  const state = { seed, patch };
  const fetch = (async (input: string | URL | Request) => {
    const url = input instanceof Request ? input.url : String(input);
    urls.push(url);
    if (typeof state.patch === "function") return state.patch(url);
    return attestationAnswer(url, { seed: state.seed, patch: state.patch });
  }) as typeof globalThis.fetch;
  return { fetch, urls, state };
}

function verifierFor(fetch: typeof globalThis.fetch) {
  return new TrustedVerifier({
    chainId: CHAIN_ID,
    attestationUrl: ATTESTATION_URL,
    fetch,
    hardwareVerifier: mockHardwareVerifier(),
  });
}

function signed(seed = TEST_SEED, response = RESPONSE) {
  return signResponse(CHAIN_ID, REQUEST, response, { seed });
}

describe("the sidecar's ML-DSA-87 vector", () => {
  const seed = hexToBytes(vector.seed);
  const keys = nodeKeys(seed);
  const headers = {
    "vRPC-Signature-MLDSA": vector.signature_base64,
    "vRPC-Pubkey-MLDSA": `0x${vector.pubkey_sha256}`,
    "vRPC-Timestamp": String(vector.timestamp_ms),
  };
  const verify = (h: Record<string, string>) =>
    verifyResponse(utf8.encode(vector.request), utf8.encode(vector.response), h, {
      chainId: vector.chain_id,
      pubkey: keys.mldsa.publicKey,
      nowMs: BigInt(vector.timestamp_ms),
    });

  test("the key derived from the seed is the sidecar's", () => {
    expect(vector.key_info).toBe("vRPC ML-DSA-87 signing key v1");
    expect(keys.mldsa.publicKey.length).toBe(2592);
    expect(bytesToHex(sha256(keys.mldsa.publicKey))).toBe(vector.pubkey_sha256);
    expect(pubkeyHashOf(keys.mldsa.publicKey)).toBe(keys.pubkeyHash);
  });

  test("the sidecar's signature verifies", async () => {
    expect(vector.signature_base64.length).toBe(6172);
    const signature = Uint8Array.from(atob(vector.signature_base64), (c) => c.charCodeAt(0));
    expect(bytesToHex(sha256(signature))).toBe(vector.signature_sha256);
    const pair = await verify(headers);
    expect(pair.verification.pubkeyHash).toBe(`0x${vector.pubkey_sha256}`);
  });

  test("the SDK's test signer reproduces it byte for byte", () => {
    const ours = signResponse(
      vector.chain_id,
      utf8.encode(vector.request),
      utf8.encode(vector.response),
      { seed, timestampMs: vector.timestamp_ms },
    );
    expect(ours["vRPC-Signature-MLDSA"]).toBe(vector.signature_base64);
    expect(ours["vRPC-Pubkey-MLDSA"]).toBe(`0x${vector.pubkey_sha256}`);
  });

  test("one flipped bit in the signature fails", async () => {
    const signature = Uint8Array.from(atob(vector.signature_base64), (c) => c.charCodeAt(0));
    signature[100] = (signature[100] ?? 0) ^ 0x01;
    let binary = "";
    for (const byte of signature) binary += String.fromCharCode(byte);
    await expect(
      verify({ ...headers, "vRPC-Signature-MLDSA": btoa(binary) }),
    ).rejects.toBeInstanceOf(BadSignature);
  });
});

describe("TrustedVerifier", () => {
  test("attests with a fresh nonce and v=2, then verifies the ML-DSA-87 signature", async () => {
    const att = attestationFetch();
    const pair = await verifierFor(att.fetch).verify(REQUEST, RESPONSE, signed());
    expect(pair.verification.pubkeyHash).toBe(TEST_PUBKEY_HASH);
    expect(att.urls).toHaveLength(1);
    const url = new URL(att.urls[0] ?? "");
    expect(url.searchParams.get("v")).toBe("2");
    expect(url.searchParams.get("nonce")).toMatch(/^[0-9a-f]{64}$/);
  });

  test("a cached key is selected by vRPC-Pubkey-MLDSA and still checks every signature", async () => {
    const att = attestationFetch();
    const verifier = verifierFor(att.fetch);
    await verifier.verify(REQUEST, RESPONSE, signed());
    await verifier.verify(REQUEST, RESPONSE, signed());
    expect(att.urls).toHaveLength(1);
    const other = utf8.encode('{"jsonrpc":"2.0","id":1,"result":"0x2"}');
    await expect(verifier.verify(REQUEST, other, signed())).rejects.toBeInstanceOf(BadSignature);
    expect(att.urls).toHaveLength(1);
  });

  test("an unknown key identifier attests again, each nonce fresh", async () => {
    const att = attestationFetch();
    const verifier = verifierFor(att.fetch);
    await verifier.verify(REQUEST, RESPONSE, signed());
    att.state.seed = OTHER_SEED;
    const pair = await verifier.verify(REQUEST, RESPONSE, signed(OTHER_SEED));
    expect(pair.verification.pubkeyHash).toBe(nodeKeys(OTHER_SEED).pubkeyHash);
    expect(att.urls).toHaveLength(2);
    const nonces = att.urls.map((u) => new URL(u).searchParams.get("nonce"));
    expect(nonces[0]).not.toBe(nonces[1]);
  });

  test("an attested key whose SHA-256 is not vRPC-Pubkey-MLDSA is not trusted or cached", async () => {
    const att = attestationFetch(OTHER_SEED);
    const verifier = verifierFor(att.fetch);
    const err = await rejectionOf(verifier.verify(REQUEST, RESPONSE, signed()));
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "pubkey-mismatch" });
    await rejectionOf(verifier.verify(REQUEST, RESPONSE, signed()));
    expect(att.urls).toHaveLength(2);
  });

  test("a response without vRPC-Signature-MLDSA fails before any attestation", async () => {
    const att = attestationFetch();
    const headers = signResponse(CHAIN_ID, REQUEST, RESPONSE, { mldsa: false });
    const err = await rejectionOf(verifierFor(att.fetch).verify(REQUEST, RESPONSE, headers));
    expect(err).toBeInstanceOf(MissingHeader);
    expect((err as Error).message).toContain("sidecar older than 0.6.0");
    expect(att.urls).toHaveLength(0);
  });

  test("a wrong body fails after the attestation and leaves the key cached", async () => {
    const att = attestationFetch();
    const verifier = verifierFor(att.fetch);
    const tampered = utf8.encode('{"jsonrpc":"2.0","id":1,"result":"0x12346"}');
    await expect(verifier.verify(REQUEST, tampered, signed())).rejects.toBeInstanceOf(BadSignature);
    await verifier.verify(REQUEST, RESPONSE, signed());
    expect(att.urls).toHaveLength(1);
  });

  test("a version 1 answer to a version 2 request fails as report-data-version", async () => {
    const att = attestationFetch(TEST_SEED, (url) =>
      attestationAnswer(url, { reportDataVersion: 1 }),
    );
    const err = await rejectionOf(verifierFor(att.fetch).verify(REQUEST, RESPONSE, signed()));
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "report-data-version" });
    expect((err as Error).message).toContain("sidecar older than 0.6.0");
    expect((err as Error).message).not.toMatch(/postQuantum|disable/i);
  });

  test.each([
    {
      label: "reportDataVersion 1 with v2 keys",
      patch: { reportDataVersion: 1 },
      reason: "report-data-version",
    },
    {
      label: 'reportDataVersion "2"',
      patch: { reportDataVersion: "2" },
      reason: "report-data-version",
    },
    {
      label: "an Ed25519-size pubkey",
      patch: { pubkey: `0x${"ab".repeat(32)}` },
      reason: "malformed",
    },
    {
      label: "an ML-DSA-65-size pubkey",
      patch: { pubkey: `0x${"ab".repeat(1952)}` },
      reason: "malformed",
    },
    {
      label: "an X25519-size encryptionPubkey",
      patch: { encryptionPubkey: `0x${"ab".repeat(32)}` },
      reason: "malformed",
    },
    { label: "no encryptionPubkey", patch: { encryptionPubkey: undefined }, reason: "malformed" },
    { label: "a pubkey without 0x", patch: { pubkey: "ab".repeat(2592) }, reason: "malformed" },
  ])("an answer with $label fails as $reason", async ({ patch, reason }) => {
    const att = attestationFetch(TEST_SEED, patch);
    const err = await rejectionOf(verifierFor(att.fetch).verify(REQUEST, RESPONSE, signed()));
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason });
  });

  test("report data that binds another X-Wing key fails CHK-A1", async () => {
    const otherXwing = `0x${bytesToHex(nodeKeys(OTHER_SEED).xwing.publicKey)}`;
    const att = attestationFetch(TEST_SEED, { encryptionPubkey: otherXwing });
    const err = await rejectionOf(verifierFor(att.fetch).verify(REQUEST, RESPONSE, signed()));
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "check", chkId: "CHK-A1" });
  });

  test("report data bound to the Ed25519 key alone fails CHK-A1", async () => {
    const att = attestationFetch(TEST_SEED, (url) => {
      const nonce = new URL(url).searchParams.get("nonce") ?? "";
      const reportData = `${bytesToHex(nodeKeys(TEST_SEED).ed25519Pubkey)}${nonce}`;
      return attestationAnswer(url, {
        patch: { quote: { quote: "00", event_log: "00", report_data: reportData, vm_config: "" } },
      });
    });
    const err = await rejectionOf(verifierFor(att.fetch).verify(REQUEST, RESPONSE, signed()));
    expect(err).toMatchObject({ reason: "check", chkId: "CHK-A1" });
  });

  test("the binding is sha256 of the tag and both keys", () => {
    const keys = nodeKeys(TEST_SEED);
    const tag = utf8.encode("vRPC-REPORTDATA-v2");
    const expected = sha256(
      new Uint8Array([...tag, ...keys.mldsa.publicKey, ...keys.xwing.publicKey]),
    );
    expect(reportDataV2Binding(keys.mldsa.publicKey, keys.xwing.publicKey)).toBe(
      `0x${bytesToHex(expected)}`,
    );
  });
});

describe("ConfidentialClient", () => {
  test("attests with v=2 and opens answers sealed to the X-Wing key", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    const response = await client.request(jsonRpcCall());
    expect(response.status).toBe(200);
    const get = node.requests.find(isGet);
    expect(new URL(get?.url ?? "").searchParams.get("v")).toBe("2");
    expect(client.getConfidentialInfo()).toMatchObject({
      nodeId: NODE_ID,
      pubkeyHash: node.pubkeyHash,
    });
  });

  test("a node older than 0.6.0 fails the attestation", async () => {
    const node = createTestNode({ legacy: true });
    const err = await rejectionOf(clientFor(node.transport).ready());
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "report-data-version" });
  });

  test("an answer without vRPC-Signature-MLDSA is not opened and drops the pin", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    await client.ready();
    node.setConfidential(async (context) => {
      const answer = await context.normal();
      const { "vRPC-Signature-MLDSA": _drop, ...headers } = answer.headers;
      return { ...answer, headers };
    });
    const err = await rejectionOf(client.request(jsonRpcCall()));
    expect(err).toBeInstanceOf(MissingHeader);
    expect(client.getConfidentialInfo()).toBeUndefined();
  });

  test("an answer naming another key is ConfidentialSignerMismatch", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    node.setConfidential(async (context) => {
      const answer = await context.normal();
      return {
        ...answer,
        headers: { ...answer.headers, ...context.sign(answer.body, { seed: OTHER_SEED }) },
      };
    });
    const err = await rejectionOf(client.request(jsonRpcCall()));
    expect(err).toBeInstanceOf(ConfidentialSignerMismatch);
    expect(err).toMatchObject({
      expectedPubkeyHash: node.pubkeyHash,
      actualPubkeyHash: nodeKeys(OTHER_SEED).pubkeyHash,
    });
  });

  test("an answer signed by another key under the pinned identifier is BadSignature", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    node.setConfidential(async (context) => {
      const answer = await context.normal();
      return {
        ...answer,
        headers: {
          ...answer.headers,
          ...context.sign(answer.body, { seed: OTHER_SEED, pubkeyHash: node.pubkeyHash }),
        },
      };
    });
    await expect(client.request(jsonRpcCall())).rejects.toBeInstanceOf(BadSignature);
  });
});
