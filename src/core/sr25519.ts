import { expandSeed, getPublicKey, sign, verify } from "@agntn/curves/sr25519";

/** Bytes of a mini secret, which Substrate expands into a key. */
const MINI_SECRET_BYTES = 32;

/** Bytes of a schnorrkel secret: the key, then its nonce. */
const SECRET_BYTES = 64;

/** What an sr25519 signature is checked against. */
interface Sr25519Check {
  readonly message: Uint8Array;
  /** 32 bytes. */
  readonly publicKey: Uint8Array;
}

/**
 * Reads an sr25519 private key: a mini secret gets expanded, a full secret passes as it is.
 * @param privateKey - 32-byte mini secret or 64-byte schnorrkel secret
 * @returns {string} The 64-byte secret as hex
 * @throws {RangeError} When the key is neither length
 */
function readSecret(privateKey: Uint8Array): string {
  if (privateKey.length === MINI_SECRET_BYTES) return expandSeed(privateKey.toHex());
  if (privateKey.length === SECRET_BYTES) return privateKey.toHex();
  throw new RangeError(
    "An sr25519 private key is a 32-byte mini secret or the 64-byte secret past a /soft junction",
  );
}

/**
 * The ristretto255 public key of an sr25519 private key.
 * @param privateKey - 32-byte mini secret or 64-byte schnorrkel secret
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the key is neither length
 */
export function sr25519PublicKey(privateKey: Uint8Array): Uint8Array {
  return Uint8Array.fromHex(getPublicKey(readSecret(privateKey)));
}

/**
 * Signs the bytes under schnorrkel's `substrate` context, with a random nonce every time.
 * @param message - The bytes to sign
 * @param privateKey - 32-byte mini secret or 64-byte schnorrkel secret
 * @returns {Uint8Array} 64 bytes
 * @throws {RangeError} When the key is neither length
 */
export function signSr25519(message: Uint8Array, privateKey: Uint8Array): Uint8Array {
  return Uint8Array.fromHex(sign(readSecret(privateKey), message));
}

/**
 * Checks an sr25519 signature under the `substrate` context.
 * @param signature - 64 bytes
 * @param check - The signed bytes and the public key
 * @returns {boolean} Whether the key signed it, false for a key or signature curves can't read
 */
export function verifySr25519(signature: Uint8Array, check: Readonly<Sr25519Check>): boolean {
  try {
    return verify(signature.toHex(), check.message, check.publicKey.toHex());
  } catch {
    return false;
  }
}
