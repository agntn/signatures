import { bech32 } from "@agntn/encodings/bech32";
import { keccak256 } from "@agntn/hashes/keccak";
import { hash160 } from "@agntn/hashes/ripemd160";
import { sha256 } from "@agntn/hashes/sha2";
import { accountOf } from "./accounts.ts";
import { equalBytes } from "./bytes.ts";
import { candidateKeys, decodePublicKey, publicKeyOf, signDigest, verifyDigest } from "./ecdsa.ts";
import { messageBytes, type Message } from "./message.ts";
import { assertOptions, assertVerification, readPrivateKey } from "./options.ts";
import { COSMOS_PREFIX_PATTERN } from "./patterns.ts";
import { readBareSignature } from "./text.ts";

/**
 * How a chain uses the key. `secp256k1` is what most do. `ethsecp256k1` is Injective, Evmos and
 * others with Ethereum accounts: Keccak-256 over the doc, and the Ethereum account in the address.
 */
export type Scheme = "secp256k1" | "ethsecp256k1";

/** The address a sign doc names, and the scheme of its key. */
export interface HashOptions {
  /** Bech32 address of the signing key. */
  readonly signer: string;
  /** Default: secp256k1. */
  readonly scheme?: Scheme;
}

/** The key that signs and the chain whose address goes into the sign doc. */
export interface SignOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
  /** Bech32 prefix of the chain, such as `osmo`. Default: cosmos. */
  readonly prefix?: string;
  /** Default: secp256k1. */
  readonly scheme?: Scheme;
}

/** The signature and who should have made it: a key on one chain, or an address. */
export type VerifyOptions = { readonly signature: string } & (
  | {
      readonly publicKey: string;
      /** Bech32 prefix the message was signed under. Default: cosmos. */
      readonly prefix?: string;
      readonly address?: undefined;
    }
  | { readonly address: string; readonly publicKey?: undefined; readonly prefix?: undefined }
);

/** Longest bech32 string the Cosmos SDK decodes, the limit its `DecodeAndConvert` passes. */
const MAX_BECH32_LENGTH = 1023;

/** Bytes of the key hash in an address; 32 of them name a contract or a module. */
const ACCOUNT_BYTES = 20;

const PREFIX = new RegExp(COSMOS_PREFIX_PATTERN, "u");

/** The hash over the sign doc, and the account of an uncompressed key, by scheme. */
const SCHEMES = {
  secp256k1: {
    digest: sha256,
    account: (key: Uint8Array) => hash160(decodePublicKey(key.toHex())),
  },
  ethsecp256k1: { digest: keccak256, account: accountOf },
} as const;

/** Every scheme a signature may turn out to use. */
const ALL_SCHEMES: readonly Scheme[] = ["secp256k1", "ethsecp256k1"];

/**
 * The sign doc Keplr's `signArbitrary` signs: amino JSON with sorted keys and zeroed fields.
 * @param signer - Bech32 address of the signing key
 * @param message - The message, carried as base64 in `data`
 * @returns {Uint8Array} The JSON bytes
 */
function signDoc(signer: string, message: Message): Uint8Array {
  const data = messageBytes(message).toBase64();
  const doc = {
    account_number: "0",
    chain_id: "",
    fee: { amount: [], gas: "0" },
    memo: "",
    msgs: [{ type: "sign/MsgSignData", value: { data, signer } }],
    sequence: "0",
  };
  return new TextEncoder().encode(JSON.stringify(doc));
}

/**
 * Reads how the chain uses its keys.
 * @param scheme - Option value
 * @returns {Scheme} The scheme, secp256k1 when left out
 * @throws {RangeError} When it is neither
 */
export function readScheme(scheme: Scheme = "secp256k1"): Scheme {
  if (Object.hasOwn(SCHEMES, scheme)) return scheme;
  throw new RangeError(
    `Cosmos chains sign by secp256k1 or ethsecp256k1, not ${JSON.stringify(scheme)}`,
  );
}

/**
 * Writes an account as an address under a chain's prefix.
 * @param account - 20 bytes
 * @param prefix - Bech32 prefix
 * @returns {string} The bech32 address
 * @throws {RangeError} When the prefix is none bech32 takes
 */
function writeAddress(account: Uint8Array, prefix: string = "cosmos"): string {
  if (!PREFIX.test(prefix)) {
    throw new RangeError(
      "A Cosmos prefix is 1 to 83 printable ASCII characters without uppercase, like osmo",
    );
  }
  return bech32.encode(prefix, account, MAX_BECH32_LENGTH);
}

/**
 * Reads the key hash out of an address.
 * @param address - Bech32 address of any Cosmos SDK chain
 * @returns {Uint8Array} 20 bytes
 * @throws {RangeError} When the text is no bech32 account
 */
function readAddress(address: string): Uint8Array {
  let bytes: Uint8Array | undefined;
  try {
    /** Without the ASCII test the Kelvin sign would pass for a `K` once lowercased. */
    if (/^[!-~]+$/u.test(address)) ({ bytes } = bech32.decode(address, MAX_BECH32_LENGTH));
  } catch {
    bytes = undefined;
  }
  if (bytes?.length === ACCOUNT_BYTES) return bytes;
  throw new RangeError("A Cosmos account address is bech32 over 20 bytes, like cosmos1...");
}

/** An address a sign doc may name, and what it holds under one scheme. */
interface SchemeSigner {
  readonly scheme: Scheme;
  /** Bech32 address, lowercase. */
  readonly signer: string;
  /** The 20 bytes in it. */
  readonly account: Uint8Array;
}

/** A signature to check under one scheme. */
interface SchemeCheck extends SchemeSigner {
  /** 64 bytes, r then s. */
  readonly compact: Uint8Array;
}

/**
 * The signer the caller names, once per scheme. A key has another address under each, an address
 * stays the same and only its key is derived another way.
 * @param options - The caller's verify options
 * @returns {SchemeSigner[]} One signer per scheme
 * @throws {TypeError} When an address comes with a prefix
 * @throws {RangeError} When the address, the public key or the prefix does not read
 */
function readSigners(options: VerifyOptions): SchemeSigner[] {
  if (options.address === undefined) {
    const publicKey = decodePublicKey(options.publicKey, { compressed: false });
    return ALL_SCHEMES.map((scheme) => {
      const account = SCHEMES[scheme].account(publicKey);
      return { scheme, account, signer: writeAddress(account, options.prefix) };
    });
  }
  if (options.prefix !== undefined) {
    throw new TypeError("An address carries its own prefix; prefix goes with publicKey");
  }
  const account = readAddress(options.address);
  const signer = options.address.toLowerCase();
  return ALL_SCHEMES.map((scheme) => ({ scheme, account, signer }));
}

/**
 * Hashes the ADR-036 sign doc of a message. This is the `z` nonce recovery takes.
 * @param message - Text or bytes
 * @param options - The address of the signer, which the doc names, and the scheme of its key
 * @returns {Uint8Array} The 32 bytes ECDSA signs
 * @throws {TypeError} When the options carry no signer
 * @throws {RangeError} When the scheme is unknown
 */
export function hash(message: Message, options: HashOptions): Uint8Array {
  assertOptions(options, "hash(message, { signer })");
  const signer: unknown = options?.signer;
  if (typeof signer !== "string") throw new TypeError("The sign doc names its signer: { signer }");
  return SCHEMES[readScheme(options.scheme)].digest(signDoc(signer, message));
}

/**
 * Signs like Keplr's `signArbitrary`: the ADR-036 sign doc through the hash of the chain's scheme.
 * @param message - Text or bytes
 * @param options - The private key as raw bytes, the bech32 prefix of the chain, and its scheme
 * @returns {string} 64 bytes of `r||s` as hex
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the key is out of range, the prefix is none bech32 takes or the scheme
 * is unknown
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey, prefix })");
  const scheme = readScheme(options.scheme);
  const account = SCHEMES[scheme].account(publicKeyOf(privateKey, { compressed: false }));
  const signer = writeAddress(account, options.prefix);
  return signDigest(hash(message, { signer, scheme }), privateKey).signature.toHex();
}

/**
 * Checks a signature under one scheme against the address in the sign doc.
 * @param message - The signed message
 * @param options - The scheme, r and s, the address the doc names and the account it holds
 * @returns {boolean} Whether a key of that account made it
 */
function holds(message: Message, options: SchemeCheck): boolean {
  const { scheme, compact, signer, account } = options;
  const digest = hash(message, { signer, scheme });
  return candidateKeys(compact, digest).some(
    (key) =>
      equalBytes(
        SCHEMES[scheme].account(decodePublicKey(key.toHex(), { compressed: false })),
        account,
      ) && verifyDigest(compact, { digest, publicKey: key, lowS: true }),
  );
}

/**
 * Checks an ADR-036 signature against the address or the public key of its signer, under either
 * scheme, since neither the signature nor the address says which one the chain uses.
 * @param message - The signed message
 * @param options - The signature as hex or base64, and who should have made it. A key goes with the
 * prefix it signed under, an address carries its own
 * @returns {boolean} Whether they did; false for a signature that does not read or a high s
 * @throws {TypeError} When the options name no signature, or not exactly one signer
 * @throws {RangeError} When the address, the public key or the prefix does not read
 */
export function verify(message: Message, options: VerifyOptions): boolean {
  assertVerification(options, "verify(message, { signature, address })");
  const compact = readBareSignature(options.signature);
  const signers = readSigners(options);
  const bytes = messageBytes(message);
  if (compact === undefined) return false;
  return signers.some((signer) => holds(bytes, { ...signer, compact }));
}
