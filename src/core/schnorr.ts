import { sign, verify } from "@agntn/curves/bip340";

/** What a BIP340 signature is checked against. */
interface SchnorrCheck {
  readonly message: Uint8Array;
  /** 32 bytes, x-only. */
  readonly publicKey: Uint8Array;
}

/**
 * Signs by BIP340 with fresh randomness.
 * @param message - Any bytes, a sighash for Taproot
 * @param privateKey - 32 bytes
 * @returns {Uint8Array} 64 bytes, x of R then s
 * @throws {RangeError} When the key is out of range
 */
export function signSchnorr(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  return Uint8Array.fromHex(sign(privateKey.toHex(), { message: message.toHex() }));
}

/**
 * Checks a BIP340 signature.
 * @param signature - 64 bytes, x of R then s
 * @param check - Message and x-only key
 * @returns {boolean} Whether the key signed it
 * @throws {RangeError} When a length is off
 */
export function verifySchnorr(signature: Uint8Array, check: Readonly<SchnorrCheck>): boolean {
  return verify(signature.toHex(), {
    message: check.message.toHex(),
    publicKey: check.publicKey.toHex(),
  });
}
