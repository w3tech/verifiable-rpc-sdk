import { DhkemX25519HkdfSha256, HpkeError } from "@hpke/core";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import {
  createRecipient,
  hideX25519,
  NODE_SEED,
  nodeKeys,
  rejectionOf,
} from "@w3tech.io/vrpc-test-support";
import appendixA from "@w3tech.io/vrpc-test-support/vectors/rfc9458-appendix-a.json";
import { describe, expect, test } from "vitest";
import { decodeInnerResponse, encodeInnerRequest } from "../src/bhttp";
import { ConfidentialDecryptFailed, MalformedConfidentialResponse } from "../src/errors";
import { createSuite, openResponse, type SealedRequest, seal, sealRequest } from "../src/ohttp";

const REQUEST_BODY = '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}';
const RESPONSE_BODY = '{"jsonrpc":"2.0","id":1,"result":"0x10"}';
const ENC_BYTES = 1120;

const recipient = createRecipient(NODE_SEED);
const nodeKey = recipient.encryptionPubkey;

function jsonRpcRequest(): Promise<Uint8Array> {
  return encodeInnerRequest({
    method: "POST",
    path: "/",
    contentType: "application/json",
    accept: "application/json",
    body: new TextEncoder().encode(REQUEST_BODY),
  });
}

function encOf(sealed: SealedRequest): string {
  return bytesToHex(sealed.body.subarray(7, 7 + ENC_BYTES));
}

async function replyTo(sealed: SealedRequest, body = RESPONSE_BODY): Promise<Uint8Array> {
  const opened = await recipient.openRequest(sealed.body);
  return opened.respond({ status: 200, headers: { "content-type": "application/json" }, body });
}

describe("RFC 9458 Appendix A with its X25519 suite", () => {
  test("seals byte-exact and opens the encapsulated response", async () => {
    const suite = createSuite(new DhkemX25519HkdfSha256(), 0x0001);
    const ekm = {
      privateKey: await suite.kem.importKey("raw", hexToBytes(appendixA.skE).slice().buffer, false),
      publicKey: await suite.kem.importKey("raw", hexToBytes(appendixA.pkE).slice().buffer, true),
    };
    const gatewayKey = hexToBytes(appendixA.keyConfig).subarray(3, 35);

    const sealed = await seal(suite, 1, gatewayKey, hexToBytes(appendixA.request), ekm);

    expect(bytesToHex(sealed.body.subarray(0, 7))).toBe("01002000010001");
    expect(bytesToHex(sealed.body)).toBe(appendixA.encapsulatedRequest);
    const secret = await sealed.opener.context.export(
      new TextEncoder().encode("message/bhttp response"),
      16,
    );
    expect(bytesToHex(new Uint8Array(secret))).toBe(appendixA.secret);
    const response = await openResponse(sealed.opener, hexToBytes(appendixA.encapsulatedResponse));
    expect(bytesToHex(response)).toBe(appendixA.response);
  });
});

describe("sealRequest", () => {
  test("uses the X-Wing header and length, and a fresh encapsulation per seal", async () => {
    const inner = await jsonRpcRequest();
    const first = await sealRequest(nodeKey, inner);
    const second = await sealRequest(nodeKey, inner);

    for (const sealed of [first, second]) {
      expect(bytesToHex(sealed.body.subarray(0, 7))).toBe("01647a00010002");
      expect(sealed.body.length).toBe(7 + ENC_BYTES + inner.length + 16);
    }
    expect(encOf(first)).not.toBe(encOf(second));
    expect(bytesToHex(first.body)).not.toBe(bytesToHex(second.body));
    // @ts-expect-error the opener only exports from its context
    void first.opener.context.seal;
  });

  test("a request without a body round-trips", async () => {
    const sealed = await sealRequest(
      nodeKey,
      await encodeInnerRequest({ method: "GET", path: "/" }),
    );
    const opened = await recipient.openRequest(sealed.body);
    expect(opened.request.method).toBe("GET");
    expect(new URL(opened.request.url).pathname).toBe("/");
    expect(await opened.request.text()).toBe("");

    const reply = await opened.respond({ status: 204 });
    const response = await decodeInnerResponse(await openResponse(sealed.opener, reply));
    expect(response.status).toBe(204);
    expect(response.body.length).toBe(0);
  });

  test("50 concurrent seals stay independent", async () => {
    const inner = await jsonRpcRequest();
    const sealed = await Promise.all(Array.from({ length: 50 }, () => sealRequest(nodeKey, inner)));
    expect(new Set(sealed.map(encOf)).size).toBe(50);

    const replies = await Promise.all(sealed.map((request, i) => replyTo(request, `reply ${i}`)));
    const order = sealed.map((_, i) => i).reverse();
    const opened = await Promise.all(
      order.map(async (i) => {
        const request = sealed[i];
        const reply = replies[i];
        if (request === undefined || reply === undefined) throw new Error("missing request");
        return decodeInnerResponse(await openResponse(request.opener, reply));
      }),
    );
    opened.forEach((response, position) => {
      expect(new TextDecoder().decode(response.body)).toBe(`reply ${order[position]}`);
    });

    const [first, second] = sealed;
    const [firstReply] = replies;
    if (first === undefined || second === undefined || firstReply === undefined) {
      throw new Error("missing request");
    }
    const error = await rejectionOf(openResponse(second.opener, firstReply));
    expect(error).toBeInstanceOf(ConfidentialDecryptFailed);
  });
});

describe("openResponse rejects", () => {
  test("a reply with one flipped ciphertext byte", async () => {
    const sealed = await sealRequest(nodeKey, await jsonRpcRequest());
    const reply = await replyTo(sealed);
    const tampered = reply.slice();
    tampered[32] = (tampered[32] ?? 0) ^ 0x01;
    const error = await rejectionOf(openResponse(sealed.opener, tampered));
    expect(error).toBeInstanceOf(ConfidentialDecryptFailed);
  });

  test("a reply sealed for another request", async () => {
    const inner = await jsonRpcRequest();
    const sealed = await sealRequest(nodeKey, inner);
    const other = await sealRequest(nodeKey, inner);
    const substituted = await replyTo(other);
    const error = await rejectionOf(openResponse(sealed.opener, substituted));
    expect(error).toBeInstanceOf(ConfidentialDecryptFailed);
  });

  test("a reply shorter than the nonce and tag", async () => {
    const sealed = await sealRequest(nodeKey, await jsonRpcRequest());
    const reply = (await replyTo(sealed)).subarray(0, 47);
    const error = await rejectionOf(openResponse(sealed.opener, reply));
    expect(error).toBeInstanceOf(MalformedConfidentialResponse);
    expect((error as MalformedConfidentialResponse).reason).toBe("too-short");
  });
});

describe("sealing to an unusable node key", () => {
  const cases = [
    { name: "an X25519-size key", key: new Uint8Array(32).fill(9) },
    { name: "a 1215-byte key", key: nodeKey.slice(0, 1215) },
  ];

  test.each(cases)("sealRequest rejects $name", async ({ key }) => {
    const error = await rejectionOf(sealRequest(key, await jsonRpcRequest()));
    expect(error).toBeInstanceOf(HpkeError);
  });
});

describe("X-Wing to a wrong key", () => {
  test("a request sealed to another node's key does not open at this node", async () => {
    const other = nodeKeys(new Uint8Array(32).fill(7)).xwing.publicKey;
    const sealed = await sealRequest(other, await jsonRpcRequest());
    await expect(recipient.openRequest(sealed.body)).rejects.toBeInstanceOf(Error);
  });

  test("the node that holds the key opens it and its answer opens at the client", async () => {
    const sealed = await sealRequest(nodeKey, await jsonRpcRequest());
    const opened = await recipient.openRequest(sealed.body);
    expect(new TextDecoder().decode(await opened.request.arrayBuffer())).toBe(REQUEST_BODY);
    const answer = await decodeInnerResponse(
      await openResponse(sealed.opener, await replyTo(sealed)),
    );
    expect(new TextDecoder().decode(answer.body)).toBe(RESPONSE_BODY);
  });
});

describe("a runtime without WebCrypto X25519", () => {
  test("seals and opens with X-Wing", async () => {
    const restore = hideX25519();
    try {
      const sealed = await sealRequest(nodeKey, await jsonRpcRequest());
      const answer = await decodeInnerResponse(
        await openResponse(sealed.opener, await replyTo(sealed)),
      );
      expect(answer.status).toBe(200);
    } finally {
      restore();
    }
  });
});
