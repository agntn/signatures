import { base58 } from "@agntn/encodings/base58";
import { readEd25519Key, signEd25519, verifyEd25519 } from "./ed25519.ts";
import { messageBytes, type Message } from "./message.ts";
import { readPrivateKey, assertVerification, type Verification } from "./options.ts";
import { SIGNATURE_BYTES, readBareSignature } from "./text.ts";

/** Chains whose keys sign the message bytes with nothing around them. */
export type Chain = "aptos" | "cardano" | "near" | "solana" | "ton";

/** The key that signs. */
export interface SignOptions {
  /** The 32-byte Ed25519 seed. */
  readonly privateKey: Uint8Array;
}

/** The signature and who should have made it. */
export type VerifyOptions = Verification & {
  /** Chain an address belongs to; a public key needs none. */
  readonly chain?: Chain;
};

/** Prefix NEAR writes in front of a base58 key, as in `ed25519:6j4b6z...`. */
const NEAR_KEY_PREFIX = "ed25519:";

/** A NEAR account name, `alice.near` or an 0x one of an Ethereum wallet. */
const NEAR_NAME = /^(?=.{2,64}$)(?:(?:[a-z\d]+[-_])*[a-z\d]+\.)*(?:[a-z\d]+[-_])*[a-z\d]+$/u;

/** Longest base58 of 32 and of 64 bytes. */
const MAX_KEY_LENGTH = 44;
const MAX_SIGNATURE_LENGTH = 88;

/**
 * Reads base58 of an exact length, the way Solana prints keys and signatures.
 * @param text - Any text
 * @param length - Bytes it has to hold
 * @returns {Uint8Array | undefined} The bytes, undefined for anything else
 */
function readBase58(text: string, length: 32 | 64): Uint8Array | undefined {
  if (text.length > (length === 32 ? MAX_KEY_LENGTH : MAX_SIGNATURE_LENGTH)) return undefined;
  try {
    const bytes = base58.decode(text);
    return bytes.length === length ? bytes : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Reads the public key out of an address, on the two chains where the address is the key.
 * @param address - Base58 on Solana, an implicit account on NEAR
 * @param chain - Chain the address belongs to
 * @returns {Uint8Array} 32 bytes
 * @throws {TypeError} When the address tells no key: on chains that hash it, for a named NEAR
 * account, or without a chain
 * @throws {RangeError} When the address does not read
 */
function readAddress(address: string, chain: Chain | undefined): Uint8Array {
  if (chain === "solana") {
    const key = readBase58(address, 32);
    if (key !== undefined) return key;
    throw new RangeError("A Solana address is base58 over 32 bytes");
  }
  if (chain === "near") {
    if (/^[0-9a-f]{64}$/u.test(address)) return Uint8Array.fromHex(address);
    if (NEAR_NAME.test(address)) {
      throw new TypeError(
        "Only an implicit NEAR account, 64 hex digits, tells its key, so pass publicKey",
      );
    }
    throw new RangeError("A NEAR account is a name like alice.near, or 64 hex digits");
  }
  if (chain === undefined) throw new TypeError("Name the chain of the address: solana or near");
  throw new TypeError(`An address on ${chain} is no public key, so pass publicKey`);
}

/**
 * Reads a public key as hex, or as the `ed25519:` and base58 form NEAR prints.
 * @param publicKey - The key in either form
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the text is neither
 */
function readPublicKey(publicKey: string): Uint8Array {
  if (!publicKey.startsWith(NEAR_KEY_PREFIX)) return readEd25519Key(publicKey, "Ed25519");
  const key = readBase58(publicKey.slice(NEAR_KEY_PREFIX.length), 32);
  if (key !== undefined) return key;
  throw new RangeError("An ed25519: public key must be 32 bytes of base58");
}

/**
 * Reads a signature in every form it fits: hex, base64, or base58 as on Solana. Base64 that lost
 * its `==` may read as base58 too, once in some 300,000.
 * @param signature - Signature text
 * @returns {Uint8Array[]} 64 bytes per reading, empty for anything else
 */
function readSignatures(signature: string): Uint8Array[] {
  return [readBase58(signature, SIGNATURE_BYTES), readBareSignature(signature)].filter(
    (bytes) => bytes !== undefined,
  );
}

/**
 * Refuses text that is no Ed25519 signature.
 * @param signature - Signature text
 * @throws {TypeError} Unless it is 64 bytes of hex, base64 or base58
 */
export function assertSignature(signature: string): void {
  if (readSignatures(signature).length > 0) return;
  throw new TypeError("Signature must be 64 bytes of hex, base64 or base58");
}

/**
 * Signs the message bytes as they are, like `signMessage` in Solana wallets. Elsewhere a wallet
 * wraps them first: NEP-413 on NEAR, CIP-8 on Cardano, TON Connect on TON, and on Aptos the
 * `fullMessage` it hands back.
 * @param message - Text or bytes
 * @param options - The seed as raw bytes
 * @returns {string} 64 bytes as hex
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the seed is not 32 bytes
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey })");
  return signEd25519(messageBytes(message), privateKey).toHex();
}

/**
 * Checks a signature over the bare message bytes.
 * @param message - The signed message
 * @param options - The signature, who should have made it, and the chain of an address
 * @returns {boolean} Whether they did; false for a signature that does not read
 * @throws {TypeError} When the options name no signature or not exactly one signer, or the address
 * is on a chain where it tells no key
 * @throws {RangeError} When the address or the public key does not read
 */
export function verify(message: Message, options: VerifyOptions): boolean {
  assertVerification(options, "verify(message, { signature, publicKey })");
  const publicKey =
    options.address === undefined
      ? readPublicKey(options.publicKey)
      : readAddress(options.address, options.chain);
  const check = { message: messageBytes(message), publicKey };
  return readSignatures(options.signature).some((signature) => verifyEd25519(signature, check));
}
