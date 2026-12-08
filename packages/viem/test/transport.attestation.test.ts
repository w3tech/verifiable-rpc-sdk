// E2E always-on attestation suite for vrpcHttp (viem half).
//
// Proves the viem adapter ALWAYS routes the NORMAL verify through the vrpc-core
// `TrustedVerifier` end-to-end against the mock verifier
// (the mock hardware verifier wired by buildVerifyPolicy):
//   1. an unknown signing pubkey triggers the attestation GET exactly once, the
//      mock resolves, the read returns the decoded value, and a second read
//      within TTL skips the fetch (cache proof).
//   2. a signed response WITHOUT `vRPC-NodeId` still verifies: the verifier
//      fetches the attestation WITHOUT a `node_id` query param (the endpoint
//      decides) and the read succeeds.
//   3. the attestation GET targets the `_vrpc/attestation` route derived from the
//      single user URL (deriveVrpcUrls) — no separate attestation base / chain.
//
// A single injected `fetchFn` serves BOTH legs: it signs the RPC POST over the
// EXACT bytes the transport emits (reusing the request-aware fixture signer) and
// answers the attestation GET through the kit's attestation stub. Offline, no
// live network.

import {
  type AttestationStub,
  attestationStub,
  CHAIN_ID,
  createTestNode,
  jsonResult,
  mockHardwareVerifier,
  rejectionOf,
  SINGLE_RESULT_BALANCE_HEX,
  signedAnswer,
  WIDE_WINDOW,
} from "@w3tech.io/vrpc-test-support";
import { serveTestNode } from "@w3tech.io/vrpc-test-support/server";
import { AttestationFailed, PostQuantumSignatureFailed, vrpcHttp } from "@w3tech.io/vrpc-viem";
import { createPublicClient, defineChain } from "viem";
import { describe, expect, onTestFinished, test } from "vitest";

// Path-ful URL (vRPC route): used verbatim as the rpc route; the attestation
// leg is `${URL}/attestation`.
const URL = "http://test.invalid/arbitrum_vrpc";
const ADDR = "0x1111111111111111111111111111111111111111" as const;
const NODE_ID = "node-abc";
// chainId is pinned via the viem client's `chain` (`chain.id`), not an option;
// TEST_CHAIN pins CHAIN_ID so these tests skip the eth_chainId bootstrap.
const TEST_CHAIN = defineChain({
  id: Number(CHAIN_ID),
  name: "vrpc-test",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: [URL] } },
});

interface SeamFetch {
  fetchFn: (url: string, init: RequestInit) => Promise<Response>;
  attestation: AttestationStub;
}

/**
 * Build a single `fetchFn` that branches on the URL: the attestation GET goes to
 * the attestation stub; every other (POST) call signs `init.body` with TEST_SEED
 * and attaches the `vRPC-*` headers (optionally omitting `vRPC-NodeId` to drive
 * the no-node_id path).
 */
function seamFetch(opts: { withNodeId?: boolean; legacy?: boolean } = {}): SeamFetch {
  const withNodeId = opts.withNodeId ?? true;
  const attestation = attestationStub();
  attestation.legacy = opts.legacy === true;
  const fetchFn = async (url: string, init: RequestInit): Promise<Response> => {
    if (url.includes("/attestation")) return attestation.fetch(url);
    // RPC POST leg: sign over the EXACT bytes the transport POSTed.
    const answer = signedAnswer(init.body as Uint8Array, jsonResult(SINGLE_RESULT_BALANCE_HEX), {
      ...(withNodeId ? { nodeId: NODE_ID } : {}),
      postQuantum: opts.legacy !== true,
    });
    return new Response(answer.body, { status: answer.status, headers: answer.headers });
  };
  return { fetchFn, attestation };
}

describe("vrpcHttp always-on attestation (viem half)", () => {
  test("routesThroughVerifierAndCaches: unknown pubkey attests once, second read within TTL skips the fetch", async () => {
    const seam = seamFetch();
    const c = createPublicClient({
      chain: TEST_CHAIN,
      transport: vrpcHttp(URL, {
        fetchFn: seam.fetchFn,
        replayWindowMs: WIDE_WINDOW,
        hardwareVerifier: mockHardwareVerifier(),
      }),
    });

    // First verified read: mock verifier runs (attestation GET once) + decodes.
    const first = await c.getBalance({ address: ADDR });
    expect(first).toBe(BigInt(SINGLE_RESULT_BALANCE_HEX));
    expect(seam.attestation.urls.length).toBe(1);

    // Second read within TTL: pubkey is cached → NO further attestation GET.
    const second = await c.getBalance({ address: ADDR });
    expect(second).toBe(BigInt(SINGLE_RESULT_BALANCE_HEX));
    expect(seam.attestation.urls.length).toBe(1);
  });

  test("noNodeIdFetchesWithoutRouting: a signed response without vRPC-NodeId verifies (attestation GET carries no node_id)", async () => {
    const seam = seamFetch({ withNodeId: false });
    const transport = vrpcHttp(URL, {
      fetchFn: seam.fetchFn,
      replayWindowMs: WIDE_WINDOW,
      hardwareVerifier: mockHardwareVerifier(),
    })({ chain: TEST_CHAIN } as never);
    const result = await transport.config.request({
      method: "eth_getBalance",
      params: [ADDR, "latest"],
    });
    expect(result).toBe(SINGLE_RESULT_BALANCE_HEX);
    // The verifier attested without a serving node id → no `node_id` query param.
    expect(seam.attestation.urls.length).toBe(1);
    expect(seam.attestation.urls.at(-1)).not.toContain("node_id");
  });

  test("derivedAttestationRoute: the attestation GET targets the `/attestation` route from the single URL", async () => {
    const seam = seamFetch();
    const c = createPublicClient({
      chain: TEST_CHAIN,
      transport: vrpcHttp(URL, {
        fetchFn: seam.fetchFn,
        replayWindowMs: WIDE_WINDOW,
        hardwareVerifier: mockHardwareVerifier(),
      }),
    });
    await c.getBalance({ address: ADDR });
    expect(seam.attestation.urls.length).toBe(1);
    expect(seam.attestation.urls.at(-1)).toContain(`${URL}/attestation`);
    expect(seam.attestation.urls.at(-1)).toContain(`node_id=${NODE_ID}`);
  });
});

describe("vrpcHttp post-quantum", () => {
  const read = (seam: SeamFetch, postQuantum?: boolean) =>
    vrpcHttp(URL, {
      fetchFn: seam.fetchFn,
      replayWindowMs: WIDE_WINDOW,
      hardwareVerifier: mockHardwareVerifier(),
      ...(postQuantum === undefined ? {} : { postQuantum }),
    })({ chain: TEST_CHAIN } as never).config.request({
      method: "eth_getBalance",
      params: [ADDR, "latest"],
    });

  test("on by default: attests with v=2 and verifies the ML-DSA-65 signature", async () => {
    const seam = seamFetch();
    await expect(read(seam)).resolves.toBe(SINGLE_RESULT_BALANCE_HEX);
    expect(new globalThis.URL(seam.attestation.urls[0] ?? "").searchParams.get("v")).toBe("2");
  });

  test("a sidecar without ML-DSA-65 support fails closed, naming the option", async () => {
    const seam = seamFetch({ legacy: true });
    const err = await rejectionOf(read(seam));
    expect(err).toBeInstanceOf(PostQuantumSignatureFailed);
    expect((err as Error).message).toContain("postQuantum: false");
  });

  test("postQuantum false talks to a sidecar without ML-DSA-65 support", async () => {
    const seam = seamFetch({ legacy: true });
    await expect(read(seam, false)).resolves.toBe(SINGLE_RESULT_BALANCE_HEX);
    expect(new globalThis.URL(seam.attestation.urls[0] ?? "").searchParams.has("v")).toBe(false);
  });

  test("confidential mode: a node without ML-DSA-65 support fails, postQuantum false works", async () => {
    const server = await serveTestNode(createTestNode({ postQuantum: false }));
    onTestFinished(() => server.close());
    const transport = (postQuantum?: boolean) =>
      vrpcHttp(`${server.url}/eth_vrpc`, {
        confidential: true,
        hardwareVerifier: mockHardwareVerifier(),
        ...(postQuantum === undefined ? {} : { postQuantum }),
      })({ chain: TEST_CHAIN } as never);
    const err = await rejectionOf(transport().value?.ready() ?? Promise.resolve());
    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "report-data-version" });
    await expect(
      transport(false).config.request({ method: "eth_blockNumber", params: [] }),
    ).resolves.toBe("0x10");
  });
});
