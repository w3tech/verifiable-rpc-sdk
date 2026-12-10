import { bytesToHex } from "@noble/hashes/utils.js";
import { AttestationError, type HardwareVerifier } from "@w3tech.io/dstack-verify";
import {
  type AttestationContext,
  countOf,
  createTestNode,
  isPost,
  jsonRpcCall,
  KEY,
  mockHardwareVerifier,
  NODE_ID,
  nodeKeys,
  rejectionOf,
  type TestOuterResponse,
} from "@w3tech.io/vrpc-test-support";
import { describe, expect, test } from "vitest";
import { AttestationFailed, AttestationUnavailable } from "../src/errors";
import { BASE_URL, clientFor } from "./support/confidential";

const utf8 = new TextEncoder();

type Fields = Record<string, unknown>;

/** The standard answer with its JSON body edited. */
async function edited(
  context: AttestationContext,
  edit: (body: Fields & { quote: Fields }) => void,
): Promise<TestOuterResponse> {
  const answer = await context.normal();
  const body = JSON.parse(new TextDecoder().decode(answer.body)) as Fields & { quote: Fields };
  edit(body);
  return { ...answer, body: utf8.encode(JSON.stringify(body)) };
}

function answer(
  status: number,
  body: Uint8Array | string,
  headers: Record<string, string> = {},
): TestOuterResponse {
  return {
    status,
    headers: { "vRPC-NodeId": NODE_ID, ...headers },
    body: typeof body === "string" ? utf8.encode(body) : body,
  };
}

function countingVerifier(): HardwareVerifier & { calls: number } {
  const verifier = {
    calls: 0,
    async verifyHardware(): Promise<void> {
      verifier.calls += 1;
    },
  };
  return verifier;
}

describe("ConfidentialClient attestation: attested key", () => {
  test("an X-Wing key the report data does not bind fails CHK-A1 and nothing is sent", async () => {
    const node = createTestNode();
    const other = nodeKeys(new Uint8Array(32).fill(7)).xwing.publicKey;
    node.setAttestation((context) =>
      edited(context, (body) => {
        body.encryptionPubkey = `0x${bytesToHex(other)}`;
      }),
    );
    const verifier = countingVerifier();
    const err = await rejectionOf(
      clientFor(node.transport, { hardwareVerifier: verifier }).request(jsonRpcCall()),
    );

    expect(err).toBeInstanceOf(AttestationFailed);
    expect(err).toMatchObject({ reason: "check", chkId: "CHK-A1" });
    expect(verifier.calls).toBe(0);
    expect(countOf(node, isPost)).toBe(0);
  });
});

describe("ConfidentialClient attestation: a transport that ignores the size cap", () => {
  test.each([200, 503])(
    "a %i answer over 1 MiB is AttestationUnavailable too-large",
    async (status) => {
      const node = createTestNode();
      node.setAttestation(() => answer(status, new Uint8Array(1_048_577)));
      const err = await rejectionOf(clientFor(node.transport).ready());

      expect(err).toBeInstanceOf(AttestationUnavailable);
      expect(err).toMatchObject({ reason: "too-large" });
    },
  );
});

describe("ConfidentialClient attestation: request", () => {
  test("the attestation GET carries the nonce and the caller's headers without content-type", async () => {
    const node = createTestNode();
    await clientFor(node.transport, {
      url: BASE_URL,
      headers: { "x-api-key": KEY, "Content-Type": "application/json" },
    }).request(jsonRpcCall());

    const get = node.requests[0];
    expect(get?.method).toBe("GET");
    const url = new URL(get?.url ?? "");
    expect(`${url.origin}${url.pathname}`).toBe(`${BASE_URL}/attestation`);
    expect(url.searchParams.get("nonce")).toMatch(/^[0-9a-f]{64}$/);
    expect(url.search).toBe(`?nonce=${url.searchParams.get("nonce")}&v=2`);
    expect(url.searchParams.has("node_id")).toBe(false);
    expect(get?.body).toBeUndefined();
    expect(get?.headers).toEqual({ "x-api-key": KEY });
  });

  test("ten concurrent cold calls share one failed attestation", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport, {
      hardwareVerifier: mockHardwareVerifier({
        fail: new AttestationError("CHK-P1", "cloud verify request failed (transport error)"),
      }),
    });
    const results = await Promise.allSettled(
      Array.from({ length: 10 }, () => client.request(jsonRpcCall())),
    );

    for (const result of results) {
      expect(result.status).toBe("rejected");
      if (result.status === "rejected") expect(result.reason).toBeInstanceOf(AttestationFailed);
    }
    expect(node.attestations()).toBe(1);
    expect(countOf(node, isPost)).toBe(0);
  });

  test("ready and request waiting on one failed attestation reject with the same error, not executed", async () => {
    const node = createTestNode();
    const client = clientFor(node.transport, {
      hardwareVerifier: mockHardwareVerifier({ fail: new AttestationError("CHK-P1", "down") }),
    });
    const [ready, call] = await Promise.all([
      rejectionOf(client.ready()),
      rejectionOf(client.request(jsonRpcCall())),
    ]);

    expect(call).toBeInstanceOf(AttestationFailed);
    expect(ready).toBe(call);
    expect((call as AttestationFailed).executed).toBe("no");
    expect(node.attestations()).toBe(1);
  });
});
