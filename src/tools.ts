/** The signature tools, declared once for every surface. Executors load on the first call. */

import { defineTool, lazy, Type, type ToolDefinition, type TString } from "@agntn/tools";
import { COSMOS_PREFIX_PATTERN } from "./core/patterns.ts";
import {
  BIP322_ADDRESS_TYPES,
  DIGEST_PATTERN,
  FINGERPRINT_PATTERN,
  HEADER_ADDRESS_TYPES,
  MAX_ADDRESS_LENGTH,
  MAX_CHAIN_LENGTH,
  MAX_MONERO_SUBADDRESS_INDEX,
  MAX_OPENPGP_LENGTH,
  MAX_PUBLIC_KEY_LENGTH,
  MAX_SIGNATURE_LENGTH,
  MAX_TYPED_DATA_LENGTH,
  MONERO_SIGNING_KEYS,
  NETWORKS,
  NONCE_KEY_PATTERN,
  NONCE_SIGNATURE_TYPES,
  PRIVATE_KEY_PATTERN,
  SCALAR_PATTERN,
  SCHEMES,
  SEC1_KEY_PATTERN,
  SECP256K1_PRIVATE_KEY_PATTERN,
} from "./tool-contract.ts";

/** Loads the executors once and never hands them to a cancelled call. */
const loadOperations = /* @__PURE__ */ lazy(() => import("./tool-operations/index.ts"));

/** No chain list: a wrong name gets the whole list back. */
const chain = Type.String({
  description: "Chain name, such as bitcoin; a wrong one lists them all",
  minLength: 1,
  maxLength: MAX_CHAIN_LENGTH,
});

const network = Type.Optional(
  Type.String({
    description: "Bitcoin family only: network to write the address for. Default: mainnet",
    enum: NETWORKS,
  }),
);

/**
 * r, s, z or a nonce.
 * @param description - What the value is
 * @returns {TString} The schema
 */
function scalar(description: string): TString {
  return Type.String({ maxLength: 66, pattern: SCALAR_PATTERN, description });
}

export const messageSignTool = defineTool({
  name: "signatures_message_sign",
  title: "Sign Message",
  description:
    "Sign a message with a private key the way the wallets of a chain do, and print the signature in their form: signmessage's base64 on Bitcoin and its forks, 0x r||s||v on ethereum, base and tron, the serialized form on sui, SigV2 on monero, hex elsewhere, solana included. near, aptos, cardano and ton get the bare message signed, not what their wallets wrap around it (NEP-413, fullMessage, CIP-8, TON Connect). Answers with the public key too, so the signature can be checked. The key, message and signature enter the transcript, so use only public or disposable material.",
  snippet: "Use to sign a message with a private key on any supported chain.",
  guidelines: [
    "Taproot addresses, and wallets that want BIP322, take signatures_bip322_sign instead",
    "cosmos signs like Keplr's signArbitrary (ADR-036) with the signer's address under prefix, polkadot like signRaw in the polkadot.js extension, xrpl like ripple-keypairs",
    "polkadot sr25519 and monero draw a nonce, so no two signatures of one message match",
  ],
  effect: "write",
  idempotent: true,
  cli: { description: "Sign a message with a private key", positional: ["chain", "message"] },
  input: Type.Object(
    {
      chain,
      message: Type.String({ description: "Message to sign, read as UTF-8" }),
      privateKey: Type.String({
        pattern: PRIVATE_KEY_PATTERN,
        description:
          "32-byte private key as hex, the spend key on monero; on polkadot also the 64-byte sr25519 secret of an account past a /soft junction",
      }),
      addressType: Type.Optional(
        Type.String({
          enum: HEADER_ADDRESS_TYPES,
          description:
            "bitcoin, bitcoingold and litecoin: address the BIP137 header names. Default: legacy, what signmessage writes",
        }),
      ),
      compressed: Type.Optional(
        Type.Boolean({
          description:
            "Bitcoin family, legacy only: false signs for the address of the uncompressed key. Default: true",
        }),
      ),
      scheme: Type.Optional(
        Type.String({
          enum: SCHEMES,
          description:
            "Curve of the key, the first one by default: sr25519 or ed25519 on polkadot, ed25519 or secp256k1 on sui, secp256k1 or ed25519 on xrpl. On cosmos secp256k1, or ethsecp256k1 for chains with Ethereum accounts, such as Injective",
        }),
      ),
      prefix: Type.Optional(
        Type.String({
          pattern: COSMOS_PREFIX_PATTERN,
          description: "cosmos only: bech32 prefix of the chain, such as osmo. Default: cosmos",
        }),
      ),
      signingKey: Type.Optional(
        Type.String({
          enum: MONERO_SIGNING_KEYS,
          description:
            "monero only: which key signs, as sign --spend or --view in monero-wallet-cli. privateKey stays the spend key. Default: spend",
        }),
      ),
      account: Type.Optional(
        Type.Integer({
          minimum: 0,
          maximum: MAX_MONERO_SUBADDRESS_INDEX,
          description: "monero only: account of the subaddress that signs. Default: 0",
        }),
      ),
      addressIndex: Type.Optional(
        Type.Integer({
          minimum: 0,
          maximum: MAX_MONERO_SUBADDRESS_INDEX,
          description:
            "monero only: index of the subaddress in its account; 0 in account 0 is the standard address. Default: 0",
        }),
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).signMessage(args),
});

export const messageVerifyTool = defineTool({
  name: "signatures_message_verify",
  title: "Verify Message",
  description:
    "Verify a message signature against the address or the public key of its signer, exactly one of them. An address is enough on Bitcoin and its forks, ethereum, base, tron, cosmos, xrpl secp256k1, sui, solana, implicit near accounts, stellar, polkadot and monero; aptos, cardano, ton and xrpl ed25519 addresses only hash the key and named near accounts don't tell it, so they need publicKey. A signature that doesn't read is an error, not a verdict. Checked offline over the bare message: what a NEAR, Cardano or TON wallet wrapped (NEP-413, CIP-8, TON Connect) or a contract wallet approved (EIP-1271) comes out invalid, or as an error when its shape is another.",
  snippet: "Use to check that an address or a public key signed a message.",
  guidelines: [
    "On bitcoin a BIP322 signature passes here as well, one with time locks aside; signatures_bip322_verify gives the reason and the locks",
    "Typed data (EIP-712) and bare digests go to signatures_message_recover",
    "An Aptos wallet signs the fullMessage it returns next to the signature, so pass that as message",
    "On polkadot a signature over the <Bytes> wrapped message passes, and so does one over the raw message, sr25519 or ed25519",
  ],
  effect: "read",
  cli: { description: "Check a message signature", positional: ["chain", "message", "signature"] },
  input: Type.Object(
    {
      chain,
      message: Type.String({ description: "Message that was signed, read as UTF-8" }),
      signature: Type.String({
        minLength: 1,
        maxLength: MAX_SIGNATURE_LENGTH,
        description:
          "Signature as the wallet printed it: base64 or smp, ful on the Bitcoin family, r||s||v hex on ethereum, base and tron, DER hex on xrpl, SigV2 or SigV1 on monero, 64 bytes of hex or base64 elsewhere (65 for ecdsa on polkadot), base58 on solana",
      }),
      address: Type.Optional(
        Type.String({
          minLength: 1,
          maxLength: MAX_ADDRESS_LENGTH,
          description: "Address that should have signed, mainnet or testnet",
        }),
      ),
      publicKey: Type.Optional(
        Type.String({
          minLength: 1,
          maxLength: MAX_PUBLIC_KEY_LENGTH,
          description:
            "Public key that should have signed, as hex: 32 bytes for ed25519 and sr25519, SEC1 for secp256k1, the public spend then view key on monero, on near also ed25519: and base58",
        }),
      ),
      prefix: Type.Optional(
        Type.String({
          pattern: COSMOS_PREFIX_PATTERN,
          description:
            "cosmos with publicKey only: bech32 prefix the message was signed under. Default: cosmos",
        }),
      ),
      signingKey: Type.Optional(
        Type.String({
          enum: MONERO_SIGNING_KEYS,
          description:
            "monero only: key that should have signed. Default: spend. A wallet hands its view key to others, so a view signature passes only when asked for",
        }),
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).verifyMessage(args),
});

export const messageRecoverTool = defineTool({
  name: "signatures_message_recover",
  title: "Recover Message Signer",
  description:
    "Recover the public key and address behind a message signature: signmessage's base64 on Bitcoin and its forks, 65-byte r||s||v on ethereum, base and tron over a personal_sign message, EIP-712 typed data or a raw digest. Any well formed signature recovers some key for any input, so pass the address the signer should hold and read the match.",
  snippet:
    "Use to learn who signed a signmessage, personal_sign or EIP-712 signature, or to check it against an address.",
  guidelines: [
    "Under a P2PKH header a compressed key matches its legacy, p2sh and segwit addresses, since Electrum signs SegWit that way; a BIP137 header names one type",
  ],
  effect: "read",
  cli: { description: "Recover the signer of a message" },
  input: Type.Object(
    {
      chain,
      message: Type.Optional(
        Type.String({
          description:
            "Message that was signed: personal_sign on ethereum and base, TIP-191 on tron, signmessage on the Bitcoin family. Pass exactly one of message, typedData and digest",
        }),
      ),
      typedData: Type.Optional(
        Type.String({
          minLength: 2,
          maxLength: MAX_TYPED_DATA_LENGTH,
          description:
            "EIP-712 typed data as JSON, the eth_signTypedData_v4 shape: types, primaryType, domain and message, addresses as 0x hex. Ethereum, base and tron",
        }),
      ),
      digest: Type.Optional(
        Type.String({
          pattern: DIGEST_PATTERN,
          description:
            "32-byte digest as hex, the hash ecrecover takes, for a contract that recovers the signer itself. Ethereum, base and tron",
        }),
      ),
      signature: Type.String({
        minLength: 1,
        maxLength: MAX_SIGNATURE_LENGTH,
        description:
          "65 bytes of r||s||v as hex on ethereum, base and tron, v as 27, 28, 0 or 1; base64 on the Bitcoin family, as bitcoin-cli signmessage, Electrum and Sparrow print it",
      }),
      address: Type.Optional(
        Type.String({
          minLength: 1,
          maxLength: MAX_ADDRESS_LENGTH,
          description: "Address the signer should hold, compared with the recovered key",
        }),
      ),
      network,
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).recoverSigner(args),
});

export const bip322SignTool = defineTool({
  name: "signatures_bip322_sign",
  title: "Sign BIP322",
  description:
    "Sign a message by BIP322 for the Bitcoin address of a private key: a simple smp signature for segwit (P2WPKH) and taproot, a full ful one for p2sh (P2SH-P2WPKH) and legacy (P2PKH). SegWit and Taproot wallets read these where signmessage stops at P2PKH. The key, message and signature enter the transcript, so use only public or disposable material.",
  snippet: "Use to sign a message for a Bitcoin SegWit or Taproot address.",
  effect: "write",
  idempotent: true,
  cli: { description: "Sign a message by BIP322", positional: ["message"] },
  input: Type.Object(
    {
      message: Type.String({ description: "Message to sign, read as UTF-8" }),
      privateKey: Type.String({
        pattern: SECP256K1_PRIVATE_KEY_PATTERN,
        description: "32-byte private key as hex",
      }),
      addressType: Type.String({
        enum: BIP322_ADDRESS_TYPES,
        description:
          "Bitcoin address to sign for: segwit (P2WPKH) and taproot get a simple signature, p2sh (P2SH-P2WPKH) and legacy (P2PKH) a full one",
      }),
      network: Type.Optional(
        Type.String({
          enum: NETWORKS,
          description:
            "Network to write the address for; the signature is the same. Default: mainnet",
        }),
      ),
      compressed: Type.Optional(
        Type.Boolean({
          description: "legacy only: false signs for the uncompressed key. Default: true",
        }),
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).signBip322(args),
});

export const bip322VerifyTool = defineTool({
  name: "signatures_bip322_verify",
  title: "Verify BIP322",
  description:
    "Verify a BIP322 signature of a message by a Bitcoin address, the proof SegWit and Taproot wallets give: simple (smp) and full (ful) for P2WPKH, P2TR key path, P2SH-P2WPKH and P2PKH, and signmessage's legacy base64 for P2PKH. Answers valid, invalid or inconclusive with the reason; P2WSH, Taproot script paths and other P2SH scripts get their hash commitments checked, then come back inconclusive, as does proof of funds. A valid one names the key it checked against.",
  snippet: "Use to check a message signature from a SegWit or Taproot wallet, with the reason.",
  effect: "read",
  cli: {
    description: "Check a BIP322 signature",
    positional: ["address", "message", "signature"],
  },
  input: Type.Object(
    {
      address: Type.String({
        minLength: 1,
        maxLength: MAX_ADDRESS_LENGTH,
        description:
          "Bitcoin address that signed, mainnet or testnet: P2PKH, P2SH-P2WPKH, P2WPKH or P2TR",
      }),
      message: Type.String({ description: "Message that was signed, read as UTF-8" }),
      signature: Type.String({
        minLength: 1,
        maxLength: MAX_SIGNATURE_LENGTH,
        description:
          "smp (simple) or ful (full) and base64, unprefixed base64 read as simple, or signmessage's base64 for a P2PKH address. For any other address signmessage's base64 goes to signatures_message_verify",
      }),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).verifyBip322(args),
});

export const openpgpInspectTool = defineTool({
  name: "signatures_openpgp_inspect",
  title: "Inspect OpenPGP",
  description:
    "Read an ASCII-armored OpenPGP public key block or cleartext signed message, versions 4 and 6, without a keyring or keyserver. A key block gives full fingerprints, algorithms, flags, expiry, revocation, the user IDs the key certifies and its subkeys with their bindings checked. A signed message gives the exact text the signature covers and who each signature claims to be from, unverified: use signatures_openpgp_verify for the verdict.",
  snippet: "Use to read what a PGP public key or a clearsigned message holds.",
  effect: "read",
  cli: {
    description: "Read a PGP key block or signed message, - for stdin",
    positional: ["armor"],
    stdin: ["armor"],
  },
  input: Type.Object(
    {
      armor: Type.String({
        minLength: 1,
        maxLength: MAX_OPENPGP_LENGTH,
        description:
          "ASCII-armored -----BEGIN PGP PUBLIC KEY BLOCK----- or -----BEGIN PGP SIGNED MESSAGE-----, BEGIN and END lines included",
      }),
    },
    { additionalProperties: false },
  ),
  execute: async ({ armor }, { signal }) => (await loadOperations(signal)).inspectOpenpgp(armor),
});

export const openpgpVerifyTool = defineTool({
  name: "signatures_openpgp_verify",
  title: "Verify OpenPGP",
  description:
    "Verify an OpenPGP cleartext signed message (-----BEGIN PGP SIGNED MESSAGE-----) against the signer's armored public key block: RSA, Ed25519 (v4 legacy and v6), Ed448 and ECDSA on secp256k1, P-256, P-384, P-521 and brainpoolP256r1, P384r1 and P512r1, over SHA-224, SHA-256, SHA-384, SHA-512, SHA3-256 or SHA3-512. Answers valid, invalid with the reason, or inconclusive when the math holds over MD5, SHA-1 or RIPEMD-160, or on DSA or RSA under 2048 bits, all retired by RFC 9580. A signing subkey counts only with a valid binding and back signature. Identity is a separate answer: pass the full fingerprint you trust to get match or mismatch. Revocation, expiry and text outside the signed block come back as warnings. Nothing gets fetched or imported.",
  snippet: "Use to check a clearsigned PGP message against a public key you already have.",
  effect: "read",
  cli: {
    description: "Check a clearsigned PGP message, - for stdin",
    positional: ["message"],
    stdin: ["message"],
  },
  input: Type.Object(
    {
      message: Type.String({
        minLength: 1,
        maxLength: MAX_OPENPGP_LENGTH,
        description:
          "Whole cleartext signed message, from -----BEGIN PGP SIGNED MESSAGE----- to -----END PGP SIGNATURE-----, line breaks and whitespace as received",
      }),
      publicKey: Type.String({
        minLength: 1,
        maxLength: MAX_OPENPGP_LENGTH,
        description:
          "ASCII-armored public key block of the signer. Nothing gets fetched from a keyserver",
      }),
      fingerprint: Type.Optional(
        Type.String({
          minLength: 40,
          maxLength: 80,
          pattern: FINGERPRINT_PATTERN,
          description:
            "Full fingerprint you already trust for the signer, 40 hex digits for a version 4 key or 64 for version 6, spaces allowed. Without it, identity stays unchecked",
        }),
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).verifyOpenpgp(args),
});

export const secp256k1NonceRecoverTool = defineTool({
  name: "signatures_secp256k1_nonce_recover",
  title: "Recover Reused Nonce Key",
  description:
    "Recover the private key behind two secp256k1 signatures that reused a nonce: the same r over two different digests. ECDSA takes s low or high; schnorr is BIP340, as Taproot signs, and needs the x-only key. The answer names the public key both signatures verify under and whether it matches publicKey. Same r over the same z leaks nothing and is refused. The private key stays out of the answer; recoverReusedNonce from @agntn/signatures/secp256k1 returns it.",
  snippet:
    "Use when two signatures from one key share r, to learn whether the key falls out and which key it is.",
  guidelines: [
    "keys_transaction_signatures_extract from @agntn/keys reads r, s and z from a Bitcoin transaction",
  ],
  effect: "read",
  cli: { description: "Find the key two signatures with one r give away" },
  input: Type.Object(
    {
      type: Type.Optional(
        Type.String({
          enum: NONCE_SIGNATURE_TYPES,
          description:
            "ecdsa for legacy and SegWit v0 signatures, schnorr for BIP340 as Taproot signs. Default: ecdsa",
        }),
      ),
      signatures: Type.Array(
        Type.Object(
          {
            r: scalar("r as hex, the same in both; for schnorr the x of R"),
            s: scalar("s as hex, low or high"),
            z: scalar(
              "The digest the signature signs as hex, a sighash in a transaction, or the message for schnorr",
            ),
          },
          { additionalProperties: false },
        ),
        { minItems: 2, maxItems: 2, description: "The two signatures that share r" },
      ),
      publicKey: Type.Optional(
        Type.String({
          pattern: NONCE_KEY_PATTERN,
          description:
            "Key the result must match: SEC1 hex, or x-only for schnorr, which needs it. Without one, ecdsa answers with the key both signatures verify under",
        }),
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).recoverReusedNonceKey(args),
});

export const secp256k1KnownNonceRecoverTool = defineTool({
  name: "signatures_secp256k1_known_nonce_recover",
  title: "Recover Known Nonce Key",
  description:
    "Recover the private key behind one secp256k1 ECDSA signature whose nonce k is known: a leaked, guessed or weak k. Checks that k gives r first and refuses it otherwise, never retrying k with its bytes reversed. The signature alone fits two keys, one if k signed s as given and one if s was flipped to the other half afterwards, so the answer lists both public keys unless publicKey picks one. The private key stays out of the answer; recoverKnownNonce from @agntn/signatures/secp256k1 returns it.",
  snippet:
    "Use when the nonce of a signature is known or guessable, to learn which key falls out of it.",
  guidelines: [
    "keys_transaction_signatures_extract from @agntn/keys reads r, s and z from a Bitcoin transaction",
  ],
  effect: "read",
  cli: { description: "Find the key one signature with a known nonce gives away" },
  input: Type.Object(
    {
      signature: Type.Object(
        {
          r: scalar("r as hex"),
          s: scalar("s as hex, as the signature carries it"),
          z: scalar("The digest the signature signs as hex"),
        },
        { additionalProperties: false, description: "The one ECDSA signature" },
      ),
      nonce: scalar("The nonce k as hex, big endian, 1 to n - 1"),
      publicKey: Type.Optional(
        Type.String({
          pattern: SEC1_KEY_PATTERN,
          description:
            "The signer's key as SEC1 hex. Without it the answer lists both keys the signature fits",
        }),
      ),
    },
    { additionalProperties: false },
  ),
  execute: async (args, { signal }) => (await loadOperations(signal)).recoverKnownNonceKey(args),
});

/** Every signature tool, in listing order. */
export const signaturesTools = [
  messageSignTool,
  messageVerifyTool,
  messageRecoverTool,
  bip322SignTool,
  bip322VerifyTool,
  openpgpInspectTool,
  openpgpVerifyTool,
  secp256k1NonceRecoverTool,
  secp256k1KnownNonceRecoverTool,
] as const satisfies readonly ToolDefinition[];

/** Longest message shown on a status line. */
const PREVIEW_LENGTH = 40;

/**
 * Cuts a message for a status line.
 * @param value - Raw argument
 * @returns {string} Its start in quotes, empty for anything but text
 */
function preview(value: unknown): string {
  if (typeof value !== "string") return "";
  return JSON.stringify(
    value.length > PREVIEW_LENGTH ? `${value.slice(0, PREVIEW_LENGTH)}...` : value,
  );
}

/**
 * What Pi and OMP show next to the title of a call. Never a key: a status line outlives the call.
 */
export const callSummaries: Readonly<
  Record<string, (args: Readonly<Record<string, unknown>>) => string>
> = {
  signatures_message_sign: ({ chain, message }) => `${String(chain)} ${preview(message)}`,
  signatures_message_verify: ({ chain, message }) => `${String(chain)} ${preview(message)}`,
  signatures_message_recover: ({ chain, message, typedData }) => {
    const input = typedData === undefined ? "digest" : "typed data";
    return `${String(chain)} ${message === undefined ? input : preview(message)}`;
  },
  signatures_bip322_sign: ({ addressType, message }) =>
    `${String(addressType)} ${preview(message)}`,
  signatures_bip322_verify: ({ message }) => preview(message),
  signatures_openpgp_inspect: ({ armor }) =>
    typeof armor === "string" && armor.includes("BEGIN PGP SIGNED MESSAGE")
      ? "signed message"
      : "key block",
  signatures_openpgp_verify: ({ fingerprint }) =>
    typeof fingerprint === "string" && fingerprint.trim() !== ""
      ? "against a fingerprint"
      : "no fingerprint",
  signatures_secp256k1_nonce_recover: ({ type }) => (type === "schnorr" ? "schnorr" : "ecdsa"),
};
