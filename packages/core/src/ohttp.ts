// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Oblivious HTTP (RFC 9458) request encapsulation and response decapsulation over HPKE.

import {
  Aes128Gcm,
  Aes256Gcm,
  CipherSuite,
  HkdfSha256,
  type KemInterface,
  type SenderContext,
  type SenderContextParams,
} from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { extract } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes } from "@noble/hashes/utils.js";

import { ConfidentialDecryptFailed, MalformedConfidentialResponse } from "./errors";

// The sidecar's X-Wing suite: KEM 0x647a, HKDF-SHA256, AES-256-GCM.
const XWING_KEY_ID = 0x01;

const utf8 = new TextEncoder();
const EMPTY = new Uint8Array(0);
const REQUEST_LABEL = utf8.encode("message/bhttp request");
const RESPONSE_LABEL = utf8.encode("message/bhttp response");
const KEY_LABEL = utf8.encode("key");
const NONCE_LABEL = utf8.encode("nonce");

export interface ResponseOpener {
  readonly suite: CipherSuite;
  readonly context: Pick<SenderContext, "export">;
  readonly enc: Uint8Array;
}

export interface SealedRequest {
  readonly body: Uint8Array;
  readonly opener: ResponseOpener;
}

export function createSuite(
  kem: KemInterface = new XWing(),
  aeadId: 0x0001 | 0x0002 = 0x0002,
): CipherSuite {
  return new CipherSuite({
    kem,
    kdf: new HkdfSha256(),
    aead: aeadId === 0x0001 ? new Aes128Gcm() : new Aes256Gcm(),
  });
}

let contractSuite: CipherSuite | undefined;

function u16(value: number): [number, number] {
  return [(value >> 8) & 0xff, value & 0xff];
}

export async function seal(
  suite: CipherSuite,
  keyId: number,
  nodeKey: Uint8Array,
  bhttpRequest: Uint8Array,
  ekm?: SenderContextParams["ekm"],
): Promise<SealedRequest> {
  const header = new Uint8Array([
    keyId,
    ...u16(suite.kem.id),
    ...u16(suite.kdf.id),
    ...u16(suite.aead.id),
  ]);
  const info = concatBytes(REQUEST_LABEL, new Uint8Array([0]), header);
  const recipientPublicKey = await suite.kem.deserializePublicKey(nodeKey);
  const params: SenderContextParams = { recipientPublicKey, info };
  if (ekm !== undefined) params.ekm = ekm;
  const context = await suite.createSenderContext(params);
  const ct = new Uint8Array(await context.seal(bhttpRequest, EMPTY));
  const enc = new Uint8Array(context.enc);
  return { body: concatBytes(header, enc, ct), opener: { suite, context, enc } };
}

export async function sealRequest(
  nodeKey: Uint8Array,
  bhttpRequest: Uint8Array,
): Promise<SealedRequest> {
  contractSuite ??= createSuite();
  return seal(contractSuite, XWING_KEY_ID, nodeKey, bhttpRequest);
}

export async function openResponse(opener: ResponseOpener, body: Uint8Array): Promise<Uint8Array> {
  const { suite, context, enc } = opener;
  const nk = suite.aead.keySize;
  const nn = suite.aead.nonceSize;
  const nonceLength = Math.max(nk, nn);
  if (body.length < nonceLength + suite.aead.tagSize) {
    throw new MalformedConfidentialResponse("too-short");
  }
  try {
    const secret = new Uint8Array(await context.export(RESPONSE_LABEL, nonceLength));
    // noble's argument order is (hash, ikm, salt), not the RFC's Extract(salt, ikm).
    const prk = extract(sha256, secret, concatBytes(enc, body.subarray(0, nonceLength)));
    const key = await suite.kdf.expand(prk, KEY_LABEL, nk);
    const nonce = await suite.kdf.expand(prk, NONCE_LABEL, nn);
    const plaintext = await suite.aead
      .createEncryptionContext(key)
      .open(nonce, body.subarray(nonceLength), EMPTY);
    return new Uint8Array(plaintext);
  } catch {
    throw new ConfidentialDecryptFailed();
  }
}
