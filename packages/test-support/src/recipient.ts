// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// In-test Oblivious HTTP recipient that answers like a node holding the seed: the X-Wing suite only.

import { Aes256Gcm, CipherSuite, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes } from "@noble/hashes/utils.js";
import { BHttpDecoder, BHttpEncoder } from "bhttp-ts";
import { nodeKeys } from "./sign";

const XWING_HEADER = "01647a00010002";
const HEADER_LENGTH = 7;
const ENC_LENGTH = 1120;
const utf8 = new TextEncoder();
const EMPTY = new Uint8Array(0);

interface OpenedRequest {
  hdr: Uint8Array;
  bhttp: Uint8Array;
  request: Request;
  sealResponse(innerBhttp: Uint8Array): Promise<Uint8Array>;
  respond(init: {
    status: number;
    headers?: Record<string, string>;
    body?: Uint8Array | string;
  }): Promise<Uint8Array>;
}

interface Recipient {
  /** The 1216-byte X-Wing key requests are sealed to. */
  encryptionPubkey: Uint8Array;
  openRequest(body: Uint8Array): Promise<OpenedRequest>;
}

export function createRecipient(seed: Uint8Array): Recipient {
  const suite = new CipherSuite({ kem: new XWing(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
  const { xwing } = nodeKeys(seed);

  async function openRequest(body: Uint8Array): Promise<OpenedRequest> {
    const hdr = body.slice(0, HEADER_LENGTH);
    if (bytesToHex(hdr) !== XWING_HEADER) throw new Error("unexpected request header");
    const enc = body.slice(HEADER_LENGTH, HEADER_LENGTH + ENC_LENGTH);
    const recipientKey = await suite.kem.deserializePrivateKey(xwing.secretKey.slice().buffer);
    const info = concatBytes(utf8.encode("message/bhttp request"), new Uint8Array([0]), hdr);
    const context = await suite.createRecipientContext({ recipientKey, enc, info });
    const bhttp = new Uint8Array(
      await context.open(body.subarray(HEADER_LENGTH + ENC_LENGTH), EMPTY),
    );
    let request: Request | undefined;

    async function sealResponse(innerBhttp: Uint8Array): Promise<Uint8Array> {
      const secret = new Uint8Array(
        await context.export(utf8.encode("message/bhttp response"), 32),
      );
      const responseNonce = crypto.getRandomValues(new Uint8Array(32));
      const prk = extract(sha256, secret, concatBytes(enc, responseNonce));
      const key = await suite.kdf.expand(prk, utf8.encode("key"), 32);
      const nonce = await suite.kdf.expand(prk, utf8.encode("nonce"), 12);
      const ct = await suite.aead.createEncryptionContext(key).seal(nonce, innerBhttp, EMPTY);
      return concatBytes(responseNonce, new Uint8Array(ct));
    }

    async function respond(init: {
      status: number;
      headers?: Record<string, string>;
      body?: Uint8Array | string;
    }): Promise<Uint8Array> {
      const responseInit: ResponseInit =
        init.headers === undefined
          ? { status: init.status }
          : { status: init.status, headers: init.headers };
      const inner = await new BHttpEncoder().encodeResponse(
        new Response(init.body ?? null, responseInit),
      );
      return sealResponse(inner);
    }

    return {
      hdr,
      bhttp,
      // Decoded on first use, so a request that bhttp-ts cannot decode still opens.
      get request() {
        request ??= new BHttpDecoder().decodeRequest(bhttp);
        return request;
      },
      sealResponse,
      respond,
    };
  }

  return { encryptionPubkey: xwing.publicKey, openRequest };
}
