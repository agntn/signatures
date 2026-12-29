# Contributing

## Setup

Build first. The `signatures mcp` and tarball tests start what is in `dist/`, and without it they skip in silence.

Working on the MCP server? The built bin serves `src/mcp.ts` in a checkout, so a change wants a restart, not a build. That's why relative imports end in `.ts` and `erasableSyntaxOnly` stays on. Plain Node runs `src/` as it is.

## What goes where

- `src/core/` does the work, one file per format.
- `src/formats/` has a thin class per format for the registry. A test compares the files with what's registered.
- `src/*.ts` are the public entries. They only re-export, so read `src/core/` for the code.
- `src/tools.ts` declares every tool once. MCP, the CLI, the AI SDK and both extensions read that list.

Dependencies point one way. Signatures can use chains, curves, hashes, encodings and transactions. It never imports `@agntn/keys`, and keys never imports signatures.

## Rules for a format

- `sign` takes raw private key bytes and prints what the wallet prints, prefix and all.
- `verify` takes an address or a public key. `false` means the signer didn't make it. If the answer needs something the caller didn't pass, throw and say what.
- `assertSignature` refuses text that isn't a signature, and the tools call it first. A cut copy must never read as forged.
- A setting the format doesn't know throws. Dropping it in silence signs the wrong thing.
- Ed25519 refuses small order keys. RFC 8032 and ZIP 215 let them through, and anybody can sign for those.
- No `@noble/*`, no `@scure/*`, no wallet SDK, tests included.

## Vectors

Every format needs a signature that somebody else made. Run the wallet's own library once, freeze the output in `test/fixtures/` and write down its name and version. Our own `sign` checked by our own `verify` proves nothing. Both can be wrong the same way.

Keys in fixtures are public. Never use one that held money.

## Tools

- Limits and patterns live in `src/tool-contract.ts`. The schema checks them, then the executor does again, because some hosts skip the schema.
- An error names the argument and never repeats its value. It may be a key. Only chain names and the names inside typed data come back.
- OMP fills options the model left alone with `""` and `0`. Both have to count as left out.
- The nonce tools answer with public keys only.

## Bitcoin

BIP322 spends a virtual output. It doesn't need a wallet. Keep `@agntn/transactions` in `devDependencies` so obuild packs the Bitcoin code without pulling `@agntn/keys` into every install.

`src/core/bitcoin-address.ts` stays until `@agntn/chains` reads testnet and writes addresses.

## Releasing

Merging the draft release PR is the whole release. [uppt](https://github.com/danielroe/uppt) keeps it current on every push to `main` and picks the version from the commit subjects. The tag then runs the tests, packs and stages the tarball. npm shows it to nobody until a maintainer approves it.
