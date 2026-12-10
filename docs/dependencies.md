# Third-party dependencies

## Policy

The SDK does not implement cryptographic primitives or the Binary HTTP codec itself.
HPKE, X-Wing (ML-KEM-768 with X25519), HKDF, AES-GCM, ML-DSA-87 and Binary HTTP come from the
libraries below. The SDK only composes them into the Oblivious HTTP message format
(RFC 9458, sections 4.3 and 4.4): a fixed header, the HPKE `info` string, the
response salt and the response key labels.

Before a dependency is added or upgraded, we review its license, maintainers,
release activity, usage, transitive dependencies, publishing provenance and known
advisories. Every version is pinned exactly. An upgrade is a new review.

## How the libraries reach your project

`@w3tech.io/vrpc-core` bundles the code of `@hpke/core`, `@hpke/hybridkem-x-wing`,
`@hpke/common`, `mlkem`, `@noble/curves`, `@noble/post-quantum`, `bhttp-ts` and `quicvarint` into
its published `dist` at build time, from the exact reviewed versions: the direct libraries are
pinned in core's `package.json`, `@hpke/common`, `mlkem` and `quicvarint` by `overrides`
in `pnpm-workspace.yaml`, and `@noble/curves` by the exact dependency of `@noble/post-quantum`, so a lockfile update cannot change any of them. Your
package manager therefore never resolves these packages or their version ranges:
npm, pnpm and Yarn (classic and Berry/PnP) install the reviewed code byte for byte.
Their MIT license texts are in `THIRD_PARTY_LICENSES` inside the package.

`@noble/hashes` stays a regular dependency, pinned to an exact version, so it is
shared with other users of the noble libraries.

## Reviewed versions

Reviewed 2026-10-15. Downloads are for the week 2026-10-06 to 2026-10-12.
`@noble/post-quantum`, `@hpke/hybridkem-x-wing`, `mlkem` and `@hpke/common` 1.13.0 were reviewed
2026-12-08 and 2026-12-09; their downloads are for the week 2026-11-30 to 2026-12-06.
`@hpke/core` 1.10.1, `bhttp-ts` 0.7.2, `quicvarint` 0.2.2 and `playwright` 1.65.2 were reviewed
2026-12-10; their downloads are for the week 2026-11-30 to 2026-12-06.
`@noble/post-quantum` 0.8.0 (2026-12-08) was not taken: it was less than a day old at review time.

| Package | Version | License | Maintainers | Latest release | Weekly downloads | Dependencies | Provenance | Known advisories |
|---|---|---|---|---|---|---|---|---|
| `@hpke/core` | 1.10.1 | MIT | 1 (Ajitomi Daisuke) | 2026-11-08 | 1,775,999 | `@hpke/common` | npm signature + SLSA v1 (GitHub Actions) | GHSA-73g8-5h73-26h4 (concurrent `seal` on one context could reuse a nonce) affects `<= 1.7.4`; fixed in 1.7.5. 1.10.1 is not affected, and the SDK seals once per context |
| `@hpke/hybridkem-x-wing` | 0.7.1 | MIT | 1 (Ajitomi Daisuke) | 2026-11-08 | 26,858 | `@hpke/common`, `mlkem` | npm signature + SLSA v1 | none |
| `@hpke/common` | 1.13.0 | MIT | 1 (Ajitomi Daisuke) | 2026-11-07 | 1,800,557 | none | npm signature + SLSA v1 | none |
| `mlkem` | 2.7.2 | MIT | 1 (Ajitomi Daisuke) | 2026-11-22 | 109,719 | none | npm signature + SLSA v1 | none |
| `@noble/curves` | 2.4.0 | MIT | 1 (Paul Miller); audited (Trail of Bits 2023, Kudelski 2023, Cure53 2024) | 2026-08-27 | 33,397,215 | `@noble/hashes` (exact) | npm signature + SLSA v1, trusted publisher with maintainer approval | none |
| `@noble/post-quantum` | 0.7.1 | MIT | 1 (Paul Miller); not independently audited, self-audited at 0.6.1 (2026-04) | 2026-08-27 | 2,285,321 | `@noble/curves`, `@noble/hashes`, `@noble/ciphers` (all 2.4.0, exact) | npm signature + SLSA v1 | none |
| `@noble/hashes` | 2.4.0 | MIT | 1 (Paul Miller) | 2026-08-27 | 97,075,664 | none | npm signature + SLSA v1, trusted publisher with maintainer approval | none |
| `bhttp-ts` | 0.7.2 | MIT | 1 (Thibault Meunier) | 2026-11-28 | 9,716 | `quicvarint` | npm signature + SLSA v1 (GitHub Actions) | none |
| `quicvarint` | 0.2.2 | MIT | 1 (Thibault Meunier) | 2026-11-18 | 18,854 | none | npm signature + SLSA v1 (GitHub Actions) | none |

Why these libraries:

- `@hpke/core` and `@hpke/hybridkem-x-wing` are the minimal HPKE set for X-Wing (KEM
  `0x647a`), HKDF-SHA256 and AES-256-GCM, from the maintainer of `@hpke/core`; `XWing` plugs
  into the same `CipherSuite`. `mlkem` is its ML-KEM-768 implementation. The X25519 half runs in
  JavaScript, so no WebCrypto X25519 support is needed. They open the sidecar's X-Wing
  known-answer vectors (key derivation, encapsulated requests and responses). We compared them
  with `ml_kem768_x25519` of `@noble/post-quantum`, which derives the same keys (the test kit
  uses it) but has no HPKE KEM interface, so the SDK would have to implement one.
- `bhttp-ts` is the only actively maintained Binary HTTP (RFC 9292) codec for
  JavaScript. It has one maintainer and few dependents; we accept that because the
  code is small, fuzz-tested and published with provenance, and because the SDK
  adds its own checks on top (framing, informational responses, request paths).
- `@noble/hashes` provides HKDF-Extract for the Oblivious HTTP response key, whose
  64-byte salt the HPKE library's own KDF does not accept.
- `@noble/post-quantum` verifies the ML-DSA-87 (FIPS 204) response signature. Only its
  `ml-dsa.js` module is bundled; that module imports
  `@noble/curves` (bundled) and `@noble/hashes` (a regular dependency), never
  `@noble/ciphers`, so `@noble/ciphers` is neither bundled nor installed in your project.

Development-only packages used to run the tests in a headless browser
(`@vitest/browser-playwright`, `playwright`) are not part of any published package.

### Development-only packages

| Package | Version | License | Maintainers | Latest release | Weekly downloads | Dependencies | Provenance | Known advisories |
|---|---|---|---|---|---|---|---|---|
| `@vitest/browser-playwright` | 4.1.10 | MIT | 5 (vitest team) | 2026-07-06 (newest 4.1.x; the 5.x line needs vitest 5) | 9,456,790 | `@vitest/browser` 4.1.10, `@vitest/mocker` 4.1.10, `tinyrainbow`; peer `vitest` exactly 4.1.10, `playwright` | npm signature + SLSA v1 | none |
| `playwright` | 1.65.2 | Apache-2.0 | 5 (Microsoft) | 2026-12-01 | 194,276,687 | `playwright-core` 1.65.2 | npm signature + SLSA v1 | none |
| `knip` | 6.42.1 | ISC | 1 | 2026-10-19 | 10,907,867 | 12 | npm signature | none |
| `jscpd` | 5.4.1 | MIT | 1 | 2026-10-09 | 2,125,963 | 0 (+ optional platform binary) | SLSA v1 | none |
| `dependency-cruiser` | 18.6.0 | MIT | 2 | 2026-10-11 | 3,310,180 | 18 | SLSA v1 | none |
| `publint` | 0.3.25 | MIT | 1 | 2026-10-01 | 989,557 | 4 | SLSA v1 | none |
| `@arethetypeswrong/cli` | 0.18.5 | MIT | 1 | 2026-07-09 | 564,068 | 7 | SLSA v1 | none |
| `@microsoft/api-extractor` | 7.59.4 | MIT | 3 | 2026-10-06 | 2,625,508 | 13 | npm signature | `sprintf-js` GHSA-hp3w-g68c-fv3c (moderate, dev-only) |
| `@vitest/coverage-v8` | 4.1.10 | MIT | 5 | 2026-07-06 | 24,912,227 | 10 | SLSA v1 | none |

`@vitest/browser-playwright` is the official vitest browser provider; its version
must equal the repository's `vitest` version. `playwright` has no install script;
the test browsers are downloaded by an explicit CI step.
`jscpd` and `dependency-cruiser` are one release behind the newest, which was less
than a day old at review time. `@vitest/coverage-v8` must equal the repository's
`vitest` version, like `@vitest/browser-playwright`.

## Accepted residual risk

- Single maintainer: every library in the reviewed-versions table has one maintainer. Mitigated by exact
  pins, provenance checks on every upgrade and the known-answer tests in this repo.
- `@noble/post-quantum`, `@hpke/hybridkem-x-wing` and `mlkem` have no independent audit.
  Mitigated by cross-implementation vectors: `packages/test-support/vectors/sidecar-mldsa87.json`
  holds an ML-DSA-87 signature the sidecar makes with the Rust `ml-dsa` crate 0.1.2, and
  `packages/test-support/vectors/sidecar-confidential.json` the sidecar's X-Wing envelopes,
  generated with the Go standard library; the unit and browser tests check both.
- Bundled code is invisible to your audit tools: `npm audit` in your project does not
  see the bundled libraries. We watch their advisories in this repository and ship a
  new SDK release when one applies.
- Ranges outside the bundled set: `@w3tech.io/vrpc-core` also depends on
  `lru-cache` (`^11.5.3`), which your package manager resolves within that range. `@w3tech.io/vrpc-proxy` depends on
  `undici` (`^8.12.1`), resolved the same way. `@w3tech.io/dstack-verify` depends on
  `@noble/hashes` at an exact version.
- Duplicate copies: if your application also installs `@hpke/*`, `mlkem`, `@noble/curves`,
  `@noble/post-quantum` or `bhttp-ts`, it carries its own copy next to the bundled one. The SDK exposes none
  of their types or objects, so the two copies never interact.
