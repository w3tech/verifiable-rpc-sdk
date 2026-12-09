import { defineConfig } from "tsup";

// ESM build for npm publish + plain-Node consumption. Workspace deps
// (@w3tech.io/*) and peer deps stay EXTERNAL (tsup default), so the shared
// vrpc-core VerificationError keeps a single identity across adapters and
// nothing is duplicated into each bundle.
//
// `errors.ts` is a second entry so it gets a leaf `@w3tech.io/vrpc-core/errors`
// subpath: dstack-verify imports the base VerificationError from there instead
// of the full barrel, breaking the core<->dstack-verify ESM init cycle that
// otherwise leaves `VerificationError` undefined at class-extends time under
// Node. `splitting` keeps a single shared chunk so identity is preserved.
// The third entry keeps the confidential client and its bundled crypto out of open-mode bundles.
export default defineConfig({
  entry: ["src/index.ts", "src/errors.ts", "src/confidential.ts"],
  format: ["esm"],
  target: ["node22", "chrome116", "firefox124", "safari17.4"],
  dts: true,
  clean: true,
  splitting: true,
  sourcemap: true,
  // Third-party crypto libraries are bundled at the lockfile's exact versions; workspace
  // packages and @noble/hashes stay external.
  noExternal: [
    "@hpke/core",
    "@hpke/hybridkem-x-wing",
    "@hpke/common",
    "@noble/curves",
    "@noble/post-quantum",
    "bhttp-ts",
    "mlkem",
    "quicvarint",
  ],
});
