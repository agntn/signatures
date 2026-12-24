# @agntn/signatures

[![npm version](https://npmx.dev/api/registry/badge/version/@agntn/signatures)](https://npmx.dev/package/@agntn/signatures)
[![npm downloads](https://npmx.dev/api/registry/badge/downloads/@agntn/signatures)](https://npmx.dev/package/@agntn/signatures)
[![license](https://npmx.dev/api/registry/badge/license/@agntn/signatures)](https://npmx.dev/package/@agntn/signatures)
[![Ask DeepWiki](https://deepwiki.com/badge.svg)](https://deepwiki.com/agntn/signatures)

✍️ Thirteen signature formats, twenty-five chains, each one in the shape its wallets print. Did this address sign that message? You get a yes, a no, or the reason nobody can tell.

> [!CAUTION]
> **Not audited.** This code has never had a security audit. Do not use it in production, with real funds or with sensitive data. It is meant for agents, puzzles and local experiments only. It comes as is, without warranty of any kind, and the authors are not liable for any loss, as the MIT license states. Anything that matters wants an audited library.

## Why?

Sign `gm` with one key on Bitcoin, Ethereum and Sui. You get base64 with a header byte, hex with a `v` at the end, and base64 again with the public key glued on. Feed one to the wrong checker and it says invalid, like somebody forged it. Here you name the chain, and the right checker takes it from there.

## ✨ Features

- 🏠 **An address is enough.** On most chains you never touch the public key.
- 🥕 **Taproot and SegWit.** BIP322 for `bc1p` and `bc1q`, and every no comes with a reason.
- 🔎 **Who signed this?** `recover` names the address on Bitcoin and its relatives, Ethereum, Base and TRON.
- 📜 **Typed data.** EIP-712 signing, checking and recovery. A value that doesn't fit its type throws.
- 🔏 **PGP without GnuPG.** A clearsigned message against a key block you already have. Nothing gets fetched.
- 🕳️ **Reused nonces.** Two signatures with the same `r` give the private key away. This finds it.
- 📦 **One format at a time.** `@agntn/signatures/eip191` brings no other format along.
- 🤖 **Nine tools.** The same ones over MCP, in Pi and OMP, for the AI SDK and in your terminal.

## 📦 Install

```bash
pnpm add @agntn/signatures
```

Node.js 26 or newer. Nothing to compile, and nothing here opens a connection.

## 🚀 First call

```bash
npx @agntn/signatures message-sign bitcoin "vires in numeris" --private-key 0000000000000000000000000000000000000000000000000000000000000001
```

```text
Signature: H55I714qzRLoTcHh9DF2/bLDyD4GeTOV18tz0zb5PqkZK2NFCLKA16LhJUgbMqk5wy5r+1txvP4vldG0+Bdrgpk=
Public key: 0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798
Format: BIP137
```

Private key 1, on purpose. Your shell remembers every flag, so never give it a key you care about. Tired of `npx`? `pnpm add -g @agntn/signatures` gets you plain `signatures`. Now check it three times:

```bash
ADDRESS=1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
SIGNATURE="H55I714qzRLoTcHh9DF2/bLDyD4GeTOV18tz0zb5PqkZK2NFCLKA16LhJUgbMqk5wy5r+1txvP4vldG0+Bdrgpk="

signatures message-verify bitcoin "vires in numeris" "$SIGNATURE" --address $ADDRESS
signatures message-verify bitcoin "Vires in numeris" "$SIGNATURE" --address $ADDRESS
signatures message-verify bitcoin "vires in numeris" "${SIGNATURE%??}" --address $ADDRESS
```

```text
Signature is valid (BIP137)
Signature is invalid (BIP137)
Message signature must be 65 bytes of base64: a header byte, then r and s
```

One capital V and it's another message. The last copy lost two characters. That one is broken, not forged, so you get an error instead of a verdict. Both exit with 1.

### Commands

| Command                         | What you get                                 | Example                                                                            |
| ------------------------------- | -------------------------------------------- | ---------------------------------------------------------------------------------- |
| `message-sign`                  | A signature in the chain's own form          | `signatures message-sign solana gm --private-key <hex>`                            |
| `message-verify`                | Valid or invalid, by address or public key   | `signatures message-verify ethereum gm <signature> --address 0x...`                |
| `message-recover`               | Who signed a message, typed data or a digest | `signatures message-recover --chain ethereum --message gm --signature <signature>` |
| `bip322-sign`                   | A BIP322 signature and its address           | `signatures bip322-sign gm --private-key <hex> --address-type taproot`             |
| `bip322-verify`                 | The verdict, its reason and time locks       | `signatures bip322-verify bc1p... gm smp...`                                       |
| `openpgp-inspect`               | What a key block or a signed message holds   | `signatures openpgp-inspect - < key.asc`                                           |
| `openpgp-verify`                | The verdict on a clearsigned message         | `signatures openpgp-verify - --public-key "$(cat key.asc)" < message.asc`          |
| `secp256k1-nonce-recover`       | The public key two signatures give away      | `signatures secp256k1-nonce-recover --signatures '[{"r":...},{"r":...}]'`          |
| `secp256k1-known-nonce-recover` | The same from one signature and its nonce    | `signatures secp256k1-known-nonce-recover --signature '{"r":...}' --nonce <hex>`   |
| `mcp`                           | The MCP server over stdio                    | `signatures mcp`                                                                   |

`--json` prints the details and `--help` lists the rest. The nonce commands keep the private key to themselves. Want it? The library hands it over.

## 🧠 Library

```ts
import { recover, sign, verify } from "@agntn/signatures";
import * as bip322 from "@agntn/signatures/bip322";

const privateKey = Uint8Array.fromHex("01".padStart(64, "0"));

const signature = sign("gm", { chain: "ethereum", privateKey });
const { address } = recover("gm", { chain: "ethereum", signature });
verify("gm", { chain: "ethereum", signature, address }); // true

const taproot = "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9";
const proof = bip322.sign("gm", { privateKey, addressType: "taproot" });
bip322.verify("gm", { signature: proof, address: taproot }).state; // "valid"
```

Keys go in as raw bytes. `verify` takes an `address` or a `publicKey`, never both. `false` means they didn't sign it, broken text included. It throws when nobody could tell, like an Aptos address without its key. A Monero view key throws too, because whoever watches the wallet has it. Pass `signingKey: "view"` if that's enough for you. And `recover` always finds somebody, so compare the address it gives you.

## 🗺️ Formats

| Import after `@agntn/signatures/` | Who signs like this                        | What it looks like        | Is the address enough?     |
| --------------------------------- | ------------------------------------------ | ------------------------- | -------------------------- |
| `bip137`                          | `signmessage` on Bitcoin and ten relatives | base64, 88 characters     | yes                        |
| `bip322`                          | Bitcoin wallets with SegWit or Taproot     | `smp` or `ful`, base64    | yes, it takes nothing else |
| `eip191`                          | `personal_sign` on Ethereum and Base       | `0x`, r, s and v          | yes                        |
| `tip191`                          | `signMessageV2` in TronWeb                 | `0x`, r, s and v          | yes                        |
| `eip712`                          | `eth_signTypedData_v4`, TRON too           | `0x`, r, s and v          | yes                        |
| `ed25519`                         | Solana wallets, bare bytes elsewhere       | 64 bytes of hex           | Solana and implicit NEAR   |
| `adr036`                          | `signArbitrary` in Keplr                   | 64 bytes of hex           | yes                        |
| `sep53`                           | The Stellar SDK                            | 64 bytes of hex           | yes                        |
| `sui`                             | `signPersonalMessage`                      | base64, public key inside | yes                        |
| `polkadot`                        | `signRaw` in the polkadot.js extension     | `0x` and 64 bytes         | yes                        |
| `xrpl`                            | `ripple-keypairs`                          | hex, DER on secp256k1     | secp256k1 only             |
| `monero`                          | `monero-wallet-cli`                        | `SigV2` and base58        | yes                        |
| `openpgp`                         | `gpg --clearsign`, checked only            | a whole text block        | no, it wants the key block |

The ten relatives are Bitcoin Cash, Bitcoin Gold, Bitcoin SV, Dash, Decred, Dogecoin, eCash, Litecoin, Pepecoin and Zcash. `ed25519` also covers Aptos, Cardano and TON. One more import, `secp256k1`, has `ecrecover`, `recoverReusedNonce` and `recoverKnownNonce`.

## 🤖 Agents

```bash
pi install npm:@agntn/signatures
omp install @agntn/signatures
```

```json
{
  "mcpServers": {
    "signatures": { "command": "npx", "args": ["-y", "@agntn/signatures", "mcp"] }
  }
}
```

Two of the nine tools sign, seven only read. Whatever a tool gets, the model has read too, private keys included. So public test keys only. On the AI SDK? `signaturesAiTools` sits in `@agntn/signatures/ai`, and the two that sign ask first.

## 🚫 What this does not do

Mnemonics, wallets and addresses live in [@agntn/keys](https://github.com/agntn/keys). NEAR, Cardano and TON wallets wrap a message before they sign it. Those wrappers aren't read yet, so you get a no, or an error when it doesn't even look like a signature. A Safe ends the same way, since EIP-1271 takes a node to ask. PGP signing stays with `gpg`.

## 🧩 Adding a format

Your wallet has its own idea? Extend `SignatureFormat`, give the class a `key` and its `chains`, then `register()` it. [`src/formats/xrpl.ts`](./src/formats/xrpl.ts) is a short one to copy.

## 🛠️ Development

```bash
pnpm install
pnpm build       # the MCP and tarball tests start what this makes
pnpm test        # vectors from other wallets, every tool, the packed tarball
pnpm lint        # builds, then lint and formatting
pnpm typecheck   # src, both extensions and the tests
```

Sending a change? Read [CONTRIBUTING.md](./CONTRIBUTING.md) first, it's short.

## 💛 Thanks

[Claude for Open Source](https://claude.com/contact-sales/claude-for-oss) and [Codex for Open Source](https://developers.openai.com/community/codex-for-oss) pay for the agents that work on this. Without them it would still be a folder inside keys.

## 📄 License

[MIT](./LICENSE)
