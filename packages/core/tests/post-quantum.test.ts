// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Post-quantum mode: the ML-DSA-65 response signature and the version 2 attestation binding,
// checked against the sidecar's own vector and with keys made here, in open and confidential mode.

import { readFileSync } from "node:fs";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import {
  attestationAnswer,
  attestationStub,
  CHAIN_ID,
  createTestNode,
  isGet,
  jsonRpcCall,
  mldsaKeyPair,
  mldsaSignatureBase64,
  mockHardwareVerifier,
  NODE_ID,
  preImageOf,
  rejectionOf,
  reportDataV2Hex,
  signResponse,
  TEST_PUBKEY_HEX,
  TEST_SEED,
  toBase64,
  WIDE_WINDOW,
} from "@w3tech.io/vrpc-test-support";
import vector from "@w3tech.io/vrpc-test-support/vectors/sidecar-post-quantum.json";
import { afterEach, describe, expect, test, vi } from "vitest";
import {
  AttestationFailed,
  BadSignature,
  PostQuantumSignatureFailed,
  VerificationError,
} from "../src/errors";
import { reportDataV2Binding } from "../src/post-quantum";
import { buildPreImage } from "../src/preimage";
import { TrustedVerifier, type TrustedVerifierOptions } from "../src/trusted-verifier";
import { clientFor } from "./support/confidential";

// verifiable-rpc-sidecar branch SHARK-4498/vrpc-ml-dsa, generated from its unit-test seed.
const VECTOR_SHA256 = "b6dfeee5c386fb0f41fd46c250fe54f8c4f561778f670254249dc927e8650065";
const VECTOR_FILE = new URL(
  import.meta.resolve("@w3tech.io/vrpc-test-support/vectors/sidecar-post-quantum.json"),
);
const HEADER = "vRPC-Signature-MLDSA65";
const ATTESTATION_URL = "https://rpc.example/eth_vrpc/attestation";
const OPT_OUT = "set postQuantum: false (vrpc-proxy: --no-post-quantum)";
const utf8 = new TextEncoder();
const REQUEST = utf8.encode('{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}');
const RESPONSE = utf8.encode('{"jsonrpc":"2.0","id":1,"result":"0x12345"}');
const OTHER_SEED = new Uint8Array(32).fill(9);

function verifierWith(
  stub: ReturnType<typeof attestationStub>,
  overrides: Partial<TrustedVerifierOptions> = {},
) {
  return new TrustedVerifier({
    chainId: CHAIN_ID,
    attestationUrl: ATTESTATION_URL,
    fetch: stub.fetch,
    hardwareVerifier: mockHardwareVerifier(),
    ...overrides,
  });
}

/** `signResponse` headers with the ML-DSA-65 header replaced, or removed when `value` is null. */
function withSignature(value: string | null, response = RESPONSE): Record<string, string> {
  const { [HEADER]: _drop, ...headers } = signResponse(CHAIN_ID, REQUEST, response);
  return value === null ? headers : { ...headers, [HEADER]: value };
}

/** The pre-image the Ed25519 signature in `headers` covers. */
function preImageFor(headers: Record<string, string>, response = RESPONSE): Uint8Array {
  return preImageOf(CHAIN_ID, REQUEST, response, BigInt(headers["vRPC-Timestamp"] ?? "0"));
}

async function failure(promise: Promise<unknown>, reason: string): Promise<Error> {
  const err = await rejectionOf(promise);
  expect(err).toBeInstanceOf(PostQuantumSignatureFailed);
  expect(err).toBeInstanceOf(VerificationError);
  expect(err).toMatchObject({ kind: "PostQuantumSignatureFailed", reason });
  return err as Error;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("the sidecar's post-quantum vector", () => {
  test("the vendored file is byte-identical to the sidecar's output", () => {
    expect(bytesToHex(sha256(readFileSync(VECTOR_FILE)))).toBe(VECTOR_SHA256);
  });

  test("the pre-image and the version 1 and 2 report data match the SDK's", () => {
    const preImage = buildPreImage(
      vector.chainId,
      utf8.encode(vector.requestBody),
      utf8.encode(vector.responseBody),
      BigInt(vector.timestampMs),
    );
    expect(bytesToHex(preImage)).toBe(vector.preImage);
    const binding = reportDataV2Binding(
      vector.ed25519Pubkey,
      hexToBytes(vector.mldsaPubkey.slice(2)),
    );
    expect(`${binding.slice(2)}${vector.nonce}`).toBe(vector.reportDataV2);
    expect(`${vector.ed25519Pubkey.slice(2)}${vector.nonce}`).toBe(vector.reportDataV1);
  });

  // The vector's nonce is fixed: the attestation runs with it, so CHK-A1 compares the vector's
  // report data with the binding the SDK computes.
  function vectorVerifier() {
    vi.spyOn(globalThis.crypto, "getRandomValues").mockImplementation(
      <T extends ArrayBufferView>(array: T) => {
        new Uint8Array(array.buffer, array.byteOffset, array.byteLength).set(
          hexToBytes(vector.nonce),
        );
        return array;
      },
    );
    const urls: string[] = [];
    const fetch = (async (url: string) => {
      urls.push(url);
      return Response.json({
        quote: { quote: "00", event_log: "00", report_data: vector.reportDataV2, vm_config: "" },
        pubkey: vector.ed25519Pubkey,
        composeHash: "deadbeef",
        mldsaPubkey: vector.mldsaPubkey,
        reportDataVersion: 2,
      });
    }) as typeof globalThis.fetch;
    const hardwareVerifier = mockHardwareVerifier();
    const verifyHardware = vi.spyOn(hardwareVerifier, "verifyHardware");
    const verifier = new TrustedVerifier({
      chainId: vector.chainId,
      attestationUrl: ATTESTATION_URL,
      replayWindowMs: WIDE_WINDOW,
      fetch,
      hardwareVerifier,
    });
    return { verifier, urls, verifyHardware };
  }

  const headers = (mldsa = vector.mldsaSignatureB64) => ({
    "vRPC-Signature": vector.ed25519Signature,
    "vRPC-Timestamp": String(vector.timestampMs),
    "vRPC-Pubkey": vector.ed25519Pubkey,
    [HEADER]: mldsa,
  });

  test("a response built from it verifies through TrustedVerifier, attestation included", async () => {
    const { verifier, urls, verifyHardware } = vectorVerifier();
    const response = utf8.encode(vector.responseBody);
    const pair = await verifier.verify(utf8.encode(vector.requestBody), response, headers());

    expect(pair.responseBytes).toBe(response);
    expect(pair.verification.pubkeyHex).toBe(vector.ed25519Pubkey);
    expect(urls).toEqual([`${ATTESTATION_URL}?nonce=${vector.nonce}&v=2`]);
    expect(verifyHardware).toHaveBeenCalledWith(
      expect.objectContaining({ reportData: vector.reportDataV2 }),
      expect.objectContaining({
        binding: {
          expectedPubkey: `0x${vector.reportDataV2.slice(0, 64)}`,
          expectedNonce: vector.nonce,
        },
      }),
    );
  });

  test("one flipped bit in its ML-DSA-65 signature fails as invalid", async () => {
    const { verifier } = vectorVerifier();
    const signature = Uint8Array.from(atob(vector.mldsaSignatureB64), (c) => c.charCodeAt(0));
    signature[100] = (signature[100] ?? 0) ^ 1;
    await failure(
      verifier.verify(
        utf8.encode(vector.requestBody),
        utf8.encode(vector.responseBody),
        headers(toBase64(signature)),
      ),
      "invalid",
    );
  });
});

describe("TrustedVerifier with postQuantum on (the default)", () => {
  test("a hybrid-signed response verifies after a version 2 attestation", async () => {
    const stub = attestationStub();
    const verifier = verifierWith(stub);
    const pair = await verifier.verify(
      REQUEST,
      RESPONSE,
      signResponse(CHAIN_ID, REQUEST, RESPONSE),
    );

    expect(pair.verification.pubkeyHex).toBe(TEST_PUBKEY_HEX);
    expect(stub.urls).toHaveLength(1);
    expect(new URL(stub.urls[0] ?? "").searchParams.get("v")).toBe("2");
  });

  test("each cached response is still checked against the attested ML-DSA-65 key", async () => {
    const stub = attestationStub();
    const verifier = verifierWith(stub);
    await verifier.verify(REQUEST, RESPONSE, signResponse(CHAIN_ID, REQUEST, RESPONSE));
    const headers = withSignature(null);
    const forged = mldsaSignatureBase64(preImageFor(headers), OTHER_SEED);

    await failure(verifier.verify(REQUEST, RESPONSE, { ...headers, [HEADER]: forged }), "invalid");
    expect(stub.urls).toHaveLength(1);
  });

  test("a flipped byte in the body fails the Ed25519 check first", async () => {
    const stub = attestationStub();
    const body = RESPONSE.slice();
    const at = body.length - 3;
    body[at] = (body[at] ?? 0) ^ 1;
    const err = await rejectionOf(
      verifierWith(stub).verify(REQUEST, body, signResponse(CHAIN_ID, REQUEST, RESPONSE)),
    );
    expect(err).toBeInstanceOf(BadSignature);
    expect(stub.urls).toHaveLength(0);
  });

  test("an ML-DSA-65 signature over another body fails as invalid", async () => {
    const other = utf8.encode('{"jsonrpc":"2.0","id":1,"result":"0x54321"}');
    const otherHeaders = signResponse(CHAIN_ID, REQUEST, other);
    const headers = {
      ...signResponse(CHAIN_ID, REQUEST, RESPONSE, {
        timestampMs: BigInt(otherHeaders["vRPC-Timestamp"] ?? "0"),
      }),
      [HEADER]: otherHeaders[HEADER] ?? "",
    };
    const err = await failure(
      verifierWith(attestationStub()).verify(REQUEST, RESPONSE, headers),
      "invalid",
    );
    expect(err).toMatchObject({ pubkeyHex: TEST_PUBKEY_HEX });
  });

  test("a signature by another ML-DSA-65 key fails as invalid", async () => {
    const stub = attestationStub();
    const headers = withSignature(null);
    const forged = mldsaSignatureBase64(preImageFor(headers), OTHER_SEED);
    await failure(
      verifierWith(stub).verify(REQUEST, RESPONSE, { ...headers, [HEADER]: forged }),
      "invalid",
    );
    expect(stub.urls).toHaveLength(1);
  });

  test("a missing header fails before any attestation and names the opt-out", async () => {
    const stub = attestationStub();
    const err = await failure(
      verifierWith(stub).verify(REQUEST, RESPONSE, withSignature(null)),
      "missing",
    );
    expect(err.message).toContain(HEADER);
    expect(err.message).toContain(OPT_OUT);
    expect(stub.urls).toHaveLength(0);
  });

  test.each([
    ["not base64", "!".repeat(4412), "is not standard base64"],
    ["unpadded base64", `${"QUJD".repeat(1102)}QUI`, "is not standard base64"],
    ["3308 bytes", toBase64(new Uint8Array(3308)), "decodes to 3308 bytes, expected 3309"],
    ["3310 bytes", toBase64(new Uint8Array(3310)), "decodes to 3310 bytes, expected 3309"],
    [
      "a repeated header",
      `${toBase64(new Uint8Array(3309))}, ${toBase64(new Uint8Array(3309))}`,
      "is not standard base64",
    ],
    ["an empty value", "", "decodes to 0 bytes, expected 3309"],
  ])("%s is malformed", async (_name, value, detail) => {
    const stub = attestationStub();
    const err = await failure(
      verifierWith(stub).verify(REQUEST, RESPONSE, withSignature(value)),
      "malformed",
    );
    expect((err as PostQuantumSignatureFailed).detail).toContain(detail);
    expect(stub.urls).toHaveLength(0);
  });

  test("3309 zero bytes are well-formed and fail as invalid", async () => {
    await failure(
      verifierWith(attestationStub()).verify(
        REQUEST,
        RESPONSE,
        withSignature(toBase64(new Uint8Array(3309))),
      ),
      "invalid",
    );
  });

  test.each([
    [
      "a sidecar without ML-DSA-65 support",
      { legacy: true },
      "the answer has no reportDataVersion",
    ],
    [
      "a version 1 answer",
      { reportDataVersion: 1 as const },
      "expected reportDataVersion 2, got 1",
    ],
  ])("%s fails the attestation and is not cached", async (_name, answer, detail) => {
    const stub = attestationStub();
    const fetch = (async (url: string) => {
      stub.urls.push(url);
      return attestationAnswer(url, answer);
    }) as typeof globalThis.fetch;
    const verifier = verifierWith(stub, { fetch });
    const err = await rejectionOf(
      verifier.verify(REQUEST, RESPONSE, signResponse(CHAIN_ID, REQUEST, RESPONSE)),
    );
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "report-data-version" });
    expect((err as AttestationFailed).detail).toContain(detail);
    expect((err as Error).message).toContain(OPT_OUT);

    await rejectionOf(
      verifier.verify(REQUEST, RESPONSE, signResponse(CHAIN_ID, REQUEST, RESPONSE)),
    );
    expect(stub.urls).toHaveLength(2);
  });

  test("report data bound to the Ed25519 key alone fails CHK-A1", async () => {
    const fetch = (async (url: string) => {
      const nonce = new URL(url).searchParams.get("nonce") ?? "";
      const keys = mldsaKeyPair(TEST_SEED);
      return Response.json({
        quote: {
          quote: "00",
          event_log: "00",
          report_data: `${TEST_PUBKEY_HEX.slice(2)}${nonce}`,
          vm_config: "",
        },
        pubkey: TEST_PUBKEY_HEX,
        composeHash: "deadbeef",
        mldsaPubkey: `0x${bytesToHex(keys.publicKey)}`,
        reportDataVersion: 2,
      });
    }) as typeof globalThis.fetch;
    const err = await rejectionOf(
      verifierWith(attestationStub(), { fetch }).verify(
        REQUEST,
        RESPONSE,
        signResponse(CHAIN_ID, REQUEST, RESPONSE),
      ),
    );
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "check", chkId: "CHK-A1" });
  });

  test("the binding is sha256 of the tag and both keys", () => {
    const { publicKey } = mldsaKeyPair(TEST_SEED);
    const expected = sha256(
      concatBytes(
        utf8.encode("vRPC-REPORTDATA-v2"),
        hexToBytes(TEST_PUBKEY_HEX.slice(2)),
        publicKey,
      ),
    );
    expect(reportDataV2Binding(TEST_PUBKEY_HEX, publicKey)).toBe(`0x${bytesToHex(expected)}`);
    expect(reportDataV2Hex(TEST_PUBKEY_HEX, publicKey)).toBe(bytesToHex(expected));
  });
});

describe("TrustedVerifier with postQuantum false", () => {
  test.each([
    ["no header", null],
    ["a garbage header", "garbage"],
    ["a signature by another key", "other"],
  ])("ignores %s and attests the Ed25519 key with version 1", async (_name, value) => {
    const stub = attestationStub();
    stub.legacy = true;
    const headers = withSignature(null);
    const header =
      value === "other" ? mldsaSignatureBase64(preImageFor(headers), OTHER_SEED) : value;
    const verifier = verifierWith(stub, { postQuantum: false });
    const pair = await verifier.verify(
      REQUEST,
      RESPONSE,
      header === null ? headers : { ...headers, [HEADER]: header },
    );
    expect(pair.verification.pubkeyHex).toBe(TEST_PUBKEY_HEX);
    expect(stub.urls).toHaveLength(1);
    expect(new URL(stub.urls[0] ?? "").searchParams.has("v")).toBe(false);
  });

  test("a sidecar with ML-DSA-65 support is attested with version 1 and its new fields ignored", async () => {
    const stub = attestationStub();
    const verifier = verifierWith(stub, { postQuantum: false });
    await verifier.verify(REQUEST, RESPONSE, signResponse(CHAIN_ID, REQUEST, RESPONSE));
    expect(stub.urls[0]).toMatch(/\/attestation\?nonce=[0-9a-f]{64}$/);
  });
});

describe("ConfidentialClient post-quantum", () => {
  test("on by default: attests with version 2 and opens hybrid-signed answers", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    const response = await client.request(jsonRpcCall());

    expect(response.status).toBe(200);
    const get = node.requests.find(isGet);
    expect(new URL(get?.url ?? "").searchParams.get("v")).toBe("2");
  });

  test("an answer without the header is not opened and drops the pin", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    await client.ready();
    node.setConfidential(async (context) => {
      const answer = await context.normal();
      const { [HEADER]: _drop, ...headers } = answer.headers;
      return { ...answer, headers };
    });
    const err = await failure(client.request(jsonRpcCall()), "missing");
    expect(err.message).toContain(OPT_OUT);
    expect(client.getConfidentialInfo()).toBeUndefined();
  });

  test("an answer signed by another ML-DSA-65 key is invalid", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport);
    node.setConfidential(async (context) => {
      const answer = await context.normal();
      const preImage = preImageOf(
        CHAIN_ID,
        context.request.body ?? new Uint8Array(0),
        answer.body,
        BigInt(answer.headers["vRPC-Timestamp"] ?? "0"),
      );
      return {
        ...answer,
        headers: { ...answer.headers, [HEADER]: mldsaSignatureBase64(preImage, OTHER_SEED) },
      };
    });
    await failure(client.request(jsonRpcCall()), "invalid");
  });

  test("a node without ML-DSA-65 support fails the attestation, naming the opt-out", async () => {
    const node = createTestNode({ postQuantum: false });
    const err = await rejectionOf(clientFor(node.transport).ready());
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "report-data-version" });
    expect((err as Error).message).toContain(OPT_OUT);
  });

  test("postQuantum false talks to a node without ML-DSA-65 support", async () => {
    const node = createTestNode({ postQuantum: false });
    const client = clientFor(node.transport, { postQuantum: false });
    const response = await client.request(jsonRpcCall());

    expect(response.status).toBe(200);
    const get = node.requests.find(isGet);
    expect(new URL(get?.url ?? "").searchParams.has("v")).toBe(false);
    expect(client.getConfidentialInfo()?.nodeId).toBe(NODE_ID);
  });

  test("postQuantum false ignores the header of a node that sends it", async () => {
    const node = createTestNode();
    node.setConfidential(async (context) => {
      const answer = await context.normal();
      return { ...answer, headers: { ...answer.headers, [HEADER]: "garbage" } };
    });
    const response = await clientFor(node.transport, { postQuantum: false }).request(jsonRpcCall());
    expect(response.status).toBe(200);
  });
});
