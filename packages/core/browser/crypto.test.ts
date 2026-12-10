import { DhkemX25519HkdfSha256 } from "@hpke/core";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { createRecipient, hideX25519, NODE_SEED, nodeKeys } from "@w3tech.io/vrpc-test-support";
import rfc9292 from "@w3tech.io/vrpc-test-support/vectors/rfc9292-section5.json";
import appendixA from "@w3tech.io/vrpc-test-support/vectors/rfc9458-appendix-a.json";
import sidecar from "@w3tech.io/vrpc-test-support/vectors/sidecar-confidential.json";
import mldsa from "@w3tech.io/vrpc-test-support/vectors/sidecar-mldsa87.json";
import { afterAll, beforeAll, describe, expect, test } from "vitest";
import { decodeInnerResponse, encodeInnerRequest } from "../src/bhttp";
import { BadSignature, MalformedConfidentialResponse } from "../src/errors";
import { createSuite, openResponse, type ResponseOpener, seal, sealRequest } from "../src/ohttp";
import { reportDataV2Binding } from "../src/post-quantum";
import { verifyResponse } from "../src/verify";

const REQUEST_BODY = '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}';
const RESPONSE_BODY = '{"jsonrpc":"2.0","id":1,"result":"0x10"}';
const utf8 = new TextEncoder();

function sidecarEnvelope(name: string): (typeof sidecar.xwing_envelopes)[number] {
  const found = sidecar.xwing_envelopes.find((candidate) => candidate.name === name);
  if (found === undefined) throw new Error(`missing envelope ${name}`);
  return found;
}

describe("in a browser without WebCrypto X25519", () => {
  let restore: (() => void) | undefined;

  beforeAll(() => {
    restore = hideX25519();
  });

  afterAll(() => {
    restore?.();
  });

  test("runs in Chrome with no process global", () => {
    expect(typeof (globalThis as { process?: unknown }).process).toBe("undefined");
    expect(navigator.userAgent).toContain("Chrome");
  });

  test("decodes RFC 9292 Figure 13 and rejects Figure 11", async () => {
    const response = await decodeInnerResponse(hexToBytes(rfc9292.figure13KnownLengthResponse));
    expect(response.status).toBe(200);
    expect(response).not.toHaveProperty("contentType");
    expect(new TextDecoder().decode(response.body)).toBe("This content contains CRLF.\r\n");

    const [result] = await Promise.allSettled([
      decodeInnerResponse(hexToBytes(rfc9292.figure11IndeterminateResponse)),
    ]);
    expect(result?.status).toBe("rejected");
    const error = (result as PromiseRejectedResult).reason;
    expect(error).toBeInstanceOf(MalformedConfidentialResponse);
    expect((error as MalformedConfidentialResponse).reason).toBe("framing");
  });

  test("the sidecar X-Wing vector encodes and its response opens and decodes", async () => {
    const vector = sidecarEnvelope("xwing-post-json-rpc");
    const bytes = await encodeInnerRequest({
      method: vector.request.method,
      path: vector.request.path,
      contentType: "application/json",
      body: utf8.encode(vector.request.body),
    });
    expect(bytesToHex(bytes)).toBe(vector.bhttp_request);

    const suite = createSuite();
    const recipientKey = await suite.kem.deserializePrivateKey(hexToBytes(vector.skR).buffer);
    const context = await suite.createRecipientContext({
      recipientKey,
      enc: hexToBytes(vector.enc),
      info: hexToBytes(vector.info),
    });
    const opener: ResponseOpener = { suite, context, enc: hexToBytes(vector.enc) };
    const secret = await opener.context.export(utf8.encode("message/bhttp response"), 32);
    expect(bytesToHex(new Uint8Array(secret))).toBe(vector.export_secret);

    const bhttp = await openResponse(opener, hexToBytes(vector.encapsulated_response));
    expect(bytesToHex(bhttp)).toBe(vector.bhttp_response);
    const response = await decodeInnerResponse(bhttp);
    expect(response.status).toBe(vector.response.status);
    expect(response.contentType).toBe("application/json");
    expect(new TextDecoder().decode(response.body)).toBe(vector.response.body);
  });

  test("a sealed JSON-RPC POST opens at the recipient and its sealed reply decodes", async () => {
    const recipient = createRecipient(NODE_SEED);
    const inner = await encodeInnerRequest({
      method: "POST",
      path: "/",
      contentType: "application/json",
      accept: "application/json",
      body: utf8.encode(REQUEST_BODY),
    });

    const sealed = await sealRequest(recipient.encryptionPubkey, inner);
    const opened = await recipient.openRequest(sealed.body);

    expect(bytesToHex(opened.hdr)).toBe("01647a00010002");
    expect(sealed.body.length).toBe(7 + 1120 + inner.length + 16);
    expect(opened.request.method).toBe("POST");
    expect(new URL(opened.request.url).pathname).toBe("/");
    expect(opened.request.headers.get("content-type")).toBe("application/json");
    expect(await opened.request.text()).toBe(REQUEST_BODY);

    const reply = await opened.respond({
      status: 200,
      headers: { "content-type": "application/json" },
      body: RESPONSE_BODY,
    });
    const response = await decodeInnerResponse(await openResponse(sealed.opener, reply));

    expect(response.status).toBe(200);
    expect(response.contentType).toBe("application/json");
    expect(new TextDecoder().decode(response.body)).toBe(RESPONSE_BODY);
  });
});

describe("in a browser with WebCrypto X25519", () => {
  test("RFC 9458 Appendix A seals byte-exact and opens the encapsulated response", async () => {
    const suite = createSuite(new DhkemX25519HkdfSha256(), 0x0001);
    const ekm = {
      privateKey: await suite.kem.importKey("raw", hexToBytes(appendixA.skE).slice().buffer, false),
      publicKey: await suite.kem.importKey("raw", hexToBytes(appendixA.pkE).slice().buffer, true),
    };
    const gatewayKey = hexToBytes(appendixA.keyConfig).subarray(3, 35);

    const sealed = await seal(suite, 1, gatewayKey, hexToBytes(appendixA.request), ekm);

    expect(bytesToHex(sealed.body)).toBe(appendixA.encapsulatedRequest);
    const secret = await sealed.opener.context.export(utf8.encode("message/bhttp response"), 16);
    expect(bytesToHex(new Uint8Array(secret))).toBe(appendixA.secret);
    const response = await openResponse(sealed.opener, hexToBytes(appendixA.encapsulatedResponse));
    expect(bytesToHex(response)).toBe(appendixA.response);
  });
});

describe("the sidecar's ML-DSA-87 vector in a browser", () => {
  const keys = nodeKeys(hexToBytes(mldsa.seed));
  const verify = (signature: string) =>
    verifyResponse(
      utf8.encode(mldsa.request),
      utf8.encode(mldsa.response),
      {
        "vRPC-Signature-MLDSA": signature,
        "vRPC-Pubkey-MLDSA": `0x${mldsa.pubkey_sha256}`,
        "vRPC-Timestamp": String(mldsa.timestamp_ms),
      },
      { chainId: mldsa.chain_id, pubkey: keys.mldsa.publicKey, nowMs: BigInt(mldsa.timestamp_ms) },
    );

  test("the signature verifies and the version 2 binding matches", async () => {
    const pair = await verify(mldsa.signature_base64);
    expect(pair.verification.pubkeyHash).toBe(`0x${mldsa.pubkey_sha256}`);
    const [vector] = sidecar.report_data_v2;
    if (vector === undefined) throw new Error("missing report data vector");
    const binding = reportDataV2Binding(
      hexToBytes(vector.mldsa_pubkey),
      hexToBytes(vector.xwing_pubkey),
    );
    expect(`${binding.slice(2)}${vector.user_nonce}`).toBe(vector.report_data);
  });

  test("a flipped signature byte does not verify", async () => {
    const bytes = Uint8Array.from(atob(mldsa.signature_base64), (c) => c.charCodeAt(0));
    bytes[10] = (bytes[10] ?? 0) ^ 0x01;
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    await expect(verify(btoa(binary))).rejects.toBeInstanceOf(BadSignature);
  });
});
