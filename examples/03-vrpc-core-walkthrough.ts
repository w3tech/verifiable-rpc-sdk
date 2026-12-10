// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// vrpc-core walkthrough: the verification engine the ethers/viem adapters wrap,
// used directly so you can see each step of the trust chain — raw verify
// primitives first (steps 1-4), then the TrustedVerifier one-shot (step 5).
import crypto from "node:crypto";

import {
  BadSignature,
  deriveVrpcUrls,
  fetchAttestation,
  TrustedVerifier,
  verifyResponse,
} from "@w3tech.io/vrpc-core";

const URL = "https://rpc.ankr.com/arbitrum_vrpc/123456";
const CHAIN_ID = "42161";

async function main() {
  // 1 — make a request; the node attaches vRPC-Signature-MLDSA, vRPC-Pubkey-MLDSA and
  // vRPC-Timestamp headers (signed inside the TEE).
  const requestBytes = new TextEncoder().encode(
    JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getBlockByNumber",
      params: ["latest", false],
    }),
  );
  const res = await fetch(URL, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: requestBytes,
  });
  const responseBytes = new Uint8Array(await res.arrayBuffer());

  // 2 — fetch the node's version 2 attestation: its ML-DSA-87 signing key, bound with a fresh
  // nonce into a TDX quote. Behind the gateway, `vRPC-NodeId` routes the fetch to the node
  // that signed the response. This step does not verify the quote; TrustedVerifier does.
  const nodeId = res.headers.get("vRPC-NodeId");
  const attestation = await fetchAttestation({
    attestationUrl: `${URL}/attestation`,
    nonce: crypto.randomBytes(32),
    ...(nodeId === null ? {} : { nodeId }),
  });
  const pubkey = Uint8Array.from(Buffer.from(attestation.pubkey.slice(2), "hex"));

  // 3 — verify the ML-DSA-87 signature over the canonical pre-image with that key.
  const verified = await verifyResponse(requestBytes, responseBytes, res.headers, {
    chainId: CHAIN_ID,
    pubkey,
  });

  // 4 — fail-closed: flip one byte and re-verify → BadSignature.
  const tampered = Uint8Array.from(responseBytes);
  const mid = tampered.length >> 1;
  tampered[mid] = (tampered[mid] ?? 0) ^ 0xff;
  await verifyResponse(requestBytes, tampered, res.headers, { chainId: CHAIN_ID, pubkey }).then(
    () => {
      throw new Error("tampered response unexpectedly verified");
    },
    (err) => {
      if (!(err instanceof BadSignature)) throw err;
    },
  );

  // 5 — the everyday seam (what the ethers/viem adapters construct):
  // lazy attestation with mandatory hardware verify, cached per signing key, then
  // signature + replay checks. Reuses the step-1 bytes — no extra fetch.
  const { attestationUrl } = deriveVrpcUrls(URL);
  const tv = new TrustedVerifier({ chainId: CHAIN_ID, attestationUrl });
  const pair = await tv.verify(requestBytes, responseBytes, res.headers);

  console.log({
    signer: verified.verification.pubkeyHash,
    trustedVerifierSigner: pair.verification.pubkeyHash,
  });
}

main();
