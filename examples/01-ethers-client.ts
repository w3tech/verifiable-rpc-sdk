// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Web3 Technologies, Inc.
// Drop-in verified ethers provider. Use it exactly like a normal ethers v6
// provider — every JSON-RPC response is cryptographically verified (ML-DSA-87 +
// TDX attestation) before ethers returns it; a tampered response throws.
import { VrpcProvider } from "@w3tech.io/vrpc-ethers";

async function main() {
  const provider = new VrpcProvider("https://rpc.ankr.com/arbitrum_vrpc/123456", "42161");

  const block = await provider.getBlock("latest");
  const balance = await provider.getBalance("0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045");

  console.log({ block: block?.number, balance });
}

main();
