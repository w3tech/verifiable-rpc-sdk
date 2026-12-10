import { readFileSync } from "node:fs";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";
import { createRecipient, nodeKeys } from "@w3tech.io/vrpc-test-support";
import vectors from "@w3tech.io/vrpc-test-support/vectors/sidecar-confidential.json";
import { describe, expect, test } from "vitest";
import { decodeInnerResponse, encodeInnerRequest } from "../src/bhttp";
import { ConfidentialDecryptFailed, InvalidInnerRequest } from "../src/errors";
import { createSuite, openResponse, type ResponseOpener, sealRequest } from "../src/ohttp";
import { reportDataV2Binding } from "../src/post-quantum";

// w3tech/verifiable-rpc-sidecar tests/vectors/confidential.json at tag v0.6.0
// (059022ddb2f57433602c4e3519541942463e058d).
const VECTORS_SHA256 = "709087d4cbcda20afe22a21b18f72c168c109d0b773c4f67444cd3f9507475a8";
const VECTORS_FILE = new URL(
  import.meta.resolve("@w3tech.io/vrpc-test-support/vectors/sidecar-confidential.json"),
);
const HDR = "01647a00010002";
const utf8 = new TextEncoder();

type Envelope = (typeof vectors.xwing_envelopes)[number];

const [keys] = vectors.xwing_key_derivation;
if (keys === undefined) throw new Error("missing X-Wing key derivation vector");

function contentType(fields: readonly { name: string; value: string }[]): string | undefined {
  return fields.find((field) => field.name === "content-type")?.value;
}

function innerRequest(envelope: Envelope) {
  const type = contentType(envelope.request.fields);
  return {
    method: envelope.request.method,
    path: envelope.request.path,
    ...(type === undefined ? {} : { contentType: type }),
    body: utf8.encode(envelope.request.body),
  };
}

async function opener(envelope: Envelope): Promise<ResponseOpener> {
  const suite = createSuite();
  const recipientKey = await suite.kem.deserializePrivateKey(hexToBytes(envelope.skR).buffer);
  const context = await suite.createRecipientContext({
    recipientKey,
    enc: hexToBytes(envelope.enc),
    info: hexToBytes(envelope.info),
  });
  return { suite, context, enc: hexToBytes(envelope.enc) };
}

function envelope(name: string): Envelope {
  const found = vectors.xwing_envelopes.find((candidate) => candidate.name === name);
  if (found === undefined) throw new Error(`missing envelope ${name}`);
  return found;
}

describe("sidecar known-answer vectors", () => {
  test("the vendored file is byte-identical to the pinned sidecar copy", () => {
    expect(bytesToHex(sha256(readFileSync(VECTORS_FILE)))).toBe(VECTORS_SHA256);
  });

  test("use the X-Wing suite", () => {
    expect(vectors.xwing_suite).toEqual({
      key_id: 1,
      kem_id: 0x647a,
      kdf_id: 0x0001,
      aead_id: 0x0002,
    });
    expect(vectors.xwing_envelopes.length).toBe(2);
    for (const { hdr, enc, encapsulated_request } of vectors.xwing_envelopes) {
      expect(hdr).toBe(HDR);
      expect(enc.length).toBe(1120 * 2);
      expect(encapsulated_request.startsWith(hdr + enc)).toBe(true);
    }
  });

  test("derive the X-Wing key from the node seed", async () => {
    expect(keys.info).toBe("vRPC X-Wing decapsulation key v1");
    const derived = nodeKeys(hexToBytes(keys.seed)).xwing;
    expect(bytesToHex(derived.secretKey)).toBe(keys.skR);
    expect(bytesToHex(derived.publicKey)).toBe(keys.pkR);
    const suite = createSuite();
    const recipientKey = await suite.kem.deserializePrivateKey(hexToBytes(keys.skR).buffer);
    expect(recipientKey).toBeDefined();
    for (const { skR, pkR } of vectors.xwing_envelopes) {
      expect(skR).toBe(keys.skR);
      expect(pkR).toBe(keys.pkR);
    }
  });

  test("bind both keys into the version 2 report data", () => {
    const [vector] = vectors.report_data_v2;
    if (vector === undefined) throw new Error("missing report data vector");
    const derived = nodeKeys(hexToBytes(vector.seed));
    expect(bytesToHex(derived.mldsa.publicKey)).toBe(vector.mldsa_pubkey);
    expect(bytesToHex(derived.xwing.publicKey)).toBe(vector.xwing_pubkey);
    const binding = reportDataV2Binding(
      hexToBytes(vector.mldsa_pubkey),
      hexToBytes(vector.xwing_pubkey),
    );
    expect(`${binding.slice(2)}${vector.user_nonce}`).toBe(vector.report_data);
  });

  test.each(vectors.xwing_rejected_requests.map((vector) => [vector.name, vector] as const))(
    "the recipient rejects %s",
    async (_, vector) => {
      const [result] = await Promise.allSettled([
        createRecipient(hexToBytes(keys.seed)).openRequest(hexToBytes(vector.encapsulated_request)),
      ]);
      expect(result?.status).toBe("rejected");
    },
  );

  test("encode the JSON-RPC request byte for byte", async () => {
    const vector = envelope("xwing-post-json-rpc");
    const bytes = await encodeInnerRequest(innerRequest(vector));
    expect(bytesToHex(bytes)).toBe(vector.bhttp_request);
  });

  test("reject the request path the sidecar answers with a bad request", async () => {
    const vector = envelope("xwing-inner-error-bad-request");
    expect(vector.outer_status).toBe(400);
    const [result] = await Promise.allSettled([encodeInnerRequest(innerRequest(vector))]);
    expect(result?.status).toBe("rejected");
    const error = (result as PromiseRejectedResult).reason;
    expect(error).toBeInstanceOf(InvalidInnerRequest);
    expect((error as InvalidInnerRequest).reason).toBe("path");
  });

  describe.each(vectors.xwing_envelopes.map((vector) => [vector.name, vector] as const))(
    "envelope %s",
    (_, vector) => {
      test("opens at the recipient", async () => {
        const opened = await createRecipient(hexToBytes(keys.seed)).openRequest(
          hexToBytes(vector.encapsulated_request),
        );
        expect(bytesToHex(opened.bhttp)).toBe(vector.bhttp_request);
      });

      test("a request sealed by the SDK opens with the sidecar's info", async () => {
        const sealed = await sealRequest(hexToBytes(vector.pkR), hexToBytes(vector.bhttp_request));
        const hdrLength = HDR.length / 2;
        expect(bytesToHex(sealed.body.subarray(0, hdrLength))).toBe(vector.hdr);
        const suite = createSuite();
        const enc = sealed.body.subarray(hdrLength, hdrLength + suite.kem.encSize);
        const recipientKey = await suite.kem.deserializePrivateKey(hexToBytes(vector.skR).buffer);
        const context = await suite.createRecipientContext({
          recipientKey,
          enc,
          info: hexToBytes(vector.info),
        });
        const pt = await context.open(sealed.body.subarray(hdrLength + enc.length));
        expect(bytesToHex(new Uint8Array(pt))).toBe(vector.bhttp_request);
      });

      test("derives the sidecar's response key and nonce", async () => {
        expect(vector.encapsulated_response.startsWith(vector.response_nonce)).toBe(true);
        const suite = createSuite();
        const salt = concatBytes(hexToBytes(vector.enc), hexToBytes(vector.response_nonce));
        const prk = extract(sha256, hexToBytes(vector.export_secret), salt);
        const key = await suite.kdf.expand(prk, utf8.encode("key"), suite.aead.keySize);
        const nonce = await suite.kdf.expand(prk, utf8.encode("nonce"), suite.aead.nonceSize);
        expect(bytesToHex(new Uint8Array(key))).toBe(vector.aead_key);
        expect(bytesToHex(new Uint8Array(nonce))).toBe(vector.aead_nonce);
      });

      test("exports the response secret and opens the response", async () => {
        const responseOpener = await opener(vector);
        const secret = await responseOpener.context.export(
          utf8.encode("message/bhttp response"),
          32,
        );
        expect(bytesToHex(new Uint8Array(secret))).toBe(vector.export_secret);

        const bhttp = await openResponse(responseOpener, hexToBytes(vector.encapsulated_response));
        expect(bytesToHex(bhttp)).toBe(vector.bhttp_response);

        const response = await decodeInnerResponse(bhttp);
        expect(response.status).toBe(vector.response.status);
        expect(response.contentType).toBe(contentType(vector.response.fields));
        expect(new TextDecoder().decode(response.body)).toBe(vector.response.body);
      });

      test("rejects a response with a flipped ciphertext byte", async () => {
        const tampered = hexToBytes(vector.encapsulated_response);
        tampered[32] = (tampered[32] ?? 0) ^ 0x01;
        const [result] = await Promise.allSettled([openResponse(await opener(vector), tampered)]);
        expect(result?.status).toBe("rejected");
        expect((result as PromiseRejectedResult).reason).toBeInstanceOf(ConfidentialDecryptFailed);
      });
    },
  );
});
