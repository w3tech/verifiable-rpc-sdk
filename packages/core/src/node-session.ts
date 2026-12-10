// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Attest one node and hold the pinned result for the Ankr Confidential RPC client.

import { raceAbort } from "./abort";
import { type AttestNodeOptions, attestNode, type NodeAttestation } from "./attestation";

type AttestedNode = NodeAttestation<string>;

export type Pin = AttestedNode & { readonly expiresAt: number };

/** A log-safe name for a failure: the error's `kind`, else its `name`. */
function errorKind(err: unknown): string {
  if (typeof err === "object" && err !== null) {
    const { kind, name } = err as { kind?: unknown; name?: unknown };
    if (typeof kind === "string") return kind;
    if (typeof name === "string") return name;
  }
  return typeof err;
}

type AttestOptions = Omit<AttestNodeOptions, "expectPubkeyHash" | "nodeId">;

export async function attestPin(opts: AttestOptions): Promise<AttestedNode> {
  const { logger } = opts;
  const started = Date.now();
  logger?.debug("confidential.attest.start");
  try {
    const node = await attestNode(opts);
    logger?.debug("confidential.attest.ok", {
      nodeId: node.nodeId,
      pubkeyHash: node.pubkeyHash,
      composeHash: node.composeHash,
      durationMs: Date.now() - started,
    });
    return node;
  } catch (err) {
    logger?.debug("confidential.attest.fail", {
      kind: errorKind(err),
      durationMs: Date.now() - started,
    });
    throw err;
  }
}

export class PinSlot {
  readonly #attest: () => Promise<AttestedNode>;
  readonly #ttlMs: number;
  #pin: Pin | undefined;
  #flight: Promise<Pin> | undefined;

  constructor(attest: () => Promise<AttestedNode>, ttlMs: number) {
    this.#attest = attest;
    this.#ttlMs = ttlMs;
  }

  current(): Pin | undefined {
    return this.#pin !== undefined && Date.now() < this.#pin.expiresAt ? this.#pin : undefined;
  }

  acquire(signal?: AbortSignal): Promise<Pin> {
    if (signal?.aborted) return Promise.reject(signal.reason);
    const pin = this.current();
    if (pin !== undefined) return Promise.resolve(pin);
    if (this.#flight === undefined) {
      const flight: Promise<Pin> = this.#attest().then(
        (node) => {
          const next: Pin = Object.freeze({ ...node, expiresAt: node.attestedAt + this.#ttlMs });
          this.#pin = next;
          this.#flight = undefined;
          return next;
        },
        (err: unknown) => {
          this.#flight = undefined;
          throw err;
        },
      );
      // Nobody may be waiting when the flight settles.
      flight.catch(() => {});
      this.#flight = flight;
    }
    // A waiter's abort never cancels the shared flight.
    return raceAbort(this.#flight, signal);
  }

  evict(pin: Pin): void {
    if (this.#pin === pin) this.#pin = undefined;
  }
}
