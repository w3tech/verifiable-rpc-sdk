// Scaffold self-check: proves the synthesized SINGLE_RESULT fixture is
// genuinely verifiable under `@w3tech.io/vrpc-core` `verifyResponse`, and that
// `fixtureRequest` yields the fixture body+headers with no network. This
// validates the offline test scaffold itself — NOT core crypto behaviors,
// which `packages/core/tests/verify.test.ts` already covers.

import { verifyResponse } from "@w3tech.io/vrpc-core";
import { CHAIN_ID, nodeKeys, TEST_PUBKEY_HASH } from "@w3tech.io/vrpc-test-support";

const PUBKEY = nodeKeys().mldsa.publicKey;

import { describe, expect, test } from "vitest";
import { SINGLE_RESULT } from "./fixtures";
import { fixtureRequest } from "./helpers";

describe("offline fixture scaffold", () => {
  test("synthesized SINGLE_RESULT verifies under vrpc-core", async () => {
    const pair = await verifyResponse(
      SINGLE_RESULT.requestBytes,
      SINGLE_RESULT.responseBytes,
      SINGLE_RESULT.headers,
      { chainId: CHAIN_ID, pubkey: PUBKEY, nowMs: SINGLE_RESULT.timestampMs },
    );
    expect(pair.responseBytes).toEqual(SINGLE_RESULT.responseBytes);
    expect(pair.verification.pubkeyHash).toBe(TEST_PUBKEY_HASH);
    expect(pair.verification.timestampMs).toBe(SINGLE_RESULT.timestampMs);
  });

  test("fixtureRequest injects the fixture body+headers via getUrlFunc", async () => {
    const req = fixtureRequest(SINGLE_RESULT.responseBytes, SINGLE_RESULT.headers);
    const resp = await req.getUrlFunc(req);
    expect(resp.statusCode).toBe(200);
    expect(resp.body).toEqual(SINGLE_RESULT.responseBytes);
    expect(resp.headers["vRPC-Signature"]).toBe(SINGLE_RESULT.headers["vRPC-Signature"]);
  });
});
