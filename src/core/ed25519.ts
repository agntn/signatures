import { getPublicKey, sign, verify } from "@agntn/curves/ed25519";
import { readHex } from "./text.ts";

/** Bytes of an Ed25519 seed and of its public key. */
const KEY_BYTES = 32;

/** What an Ed25519 signature is checked against. */
interface Ed25519Check {
  readonly message: Uint8Array;
  /** 32 bytes. */
  readonly publicKey: Uint8Array;
}

/**
 * Refuses bytes that are no Ed25519 seed.
 * @param privateKey - Any bytes
 * @throws {RangeError} Unless they are 32
 */
export function assertSeed(privateKey: Uint8Array): void {
  if (privateKey.length === KEY_BYTES) return;
  throw new RangeError("An Ed25519 private key is its 32-byte seed");
}

/**
 * The public key of an Ed25519 seed.
 * @param privateKey - 32 bytes
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the seed is not 32 bytes
 */
export function ed25519PublicKey(privateKey: Uint8Array): Uint8Array {
  assertSeed(privateKey);
  return Uint8Array.fromHex(getPublicKey(privateKey.toHex()));
}

/**
 * Signs the raw bytes with plain Ed25519.
 * @param message - Bytes to sign
 * @param privateKey - 32 bytes
 * @returns {Uint8Array} 64 bytes, R then S
 * @throws {RangeError} When the seed is not 32 bytes
 */
export function signEd25519(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  assertSeed(privateKey);
  return Uint8Array.fromHex(sign(privateKey.toHex(), { message: message.toHex() }));
}

/**
 * Checks plain Ed25519 over the raw bytes, by the strict rules of RFC 8032. ZIP 215 takes keys of
 * small order too, and for those anyone can write a signature that holds over every message.
 * @param signature - 64 bytes, R then S
 * @param check - Message and key
 * @returns {boolean} Whether the key signed it
 * @throws {RangeError} When a length is off
 */
export function verifyEd25519(signature: Uint8Array, check: Readonly<Ed25519Check>): boolean {
  return verify(signature.toHex(), {
    message: check.message.toHex(),
    publicKey: check.publicKey.toHex(),
    zip215: false,
  });
}

/**
 * Reads a 32-byte public key from hex.
 * @param publicKey - Hex, with or without 0x
 * @param owner - Whose key it is, for the error
 * @returns {Uint8Array} The 32 bytes
 * @throws {RangeError} When the text is anything else
 */
export function readEd25519Key(publicKey: string, owner: string): Uint8Array {
  const bytes = readHex(publicKey);
  if (bytes?.length === KEY_BYTES) return bytes;
  throw new RangeError(`${owner} public key must be 32 bytes of hex`);
}
