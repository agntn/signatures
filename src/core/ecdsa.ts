import {
  convertPoint,
  multiplyGenerator,
  recoverPublicKey,
  secp256k1,
  sign,
  verify,
} from "@agntn/curves/secp256k1";
import { bytesToNumberBE } from "./bytes.ts";

/** The one refusal for a public key that isn't a SEC1 point. */
export const INVALID_PUBLIC_KEY = "Invalid SEC1 secp256k1 public key";

/** SEC1 output form; the point stays the same. */
export interface PointEncoding {
  readonly compressed?: boolean;
}

/** What an ECDSA signature is checked against. */
interface EcdsaCheck {
  readonly digest: Uint8Array;
  /** SEC1, compressed or not. */
  readonly publicKey: Uint8Array;
  /** Refuse s above n / 2, as BIP 62, BIP 146 and EIP-2 do. */
  readonly lowS: boolean;
}

/** What an ECDSA key comes back from. */
interface EcdsaRecovery extends PointEncoding {
  readonly digest: Uint8Array;
  /** 0 to 3, as Core and Ethereum carry it. */
  readonly recovery: number;
}

/** An ECDSA signature with low s, and the id that recovers its key. */
interface RecoverableSignature {
  /** 64 bytes, r then s. */
  readonly signature: Uint8Array;
  /** 0 to 3, as Core and Ethereum carry it. */
  readonly recovery: number;
}

/**
 * Trims a digest to what ECDSA reads: 32 bytes, zero when empty.
 * @param digest - The signed digest
 * @returns {string} Hex for curves
 */
function digestHex(digest: Uint8Array): string {
  return digest.length === 0 ? "00" : digest.subarray(0, 32).toHex();
}

/**
 * Refuses bytes that are no private key.
 * @param key - Any bytes
 * @throws {RangeError} Unless they are 32 bytes from 1 to the curve order minus 1
 */
export function assertPrivateKey(key: Uint8Array): void {
  const secret = key.length === 32 ? bytesToNumberBE(key) : 0n;
  if (secret > 0n && secret < secp256k1.n) return;
  throw new RangeError("A secp256k1 private key is 32 bytes, above zero and below the curve order");
}

/**
 * Multiplies G by a private key, in the same steps for any key.
 * @param privateKey - 32 bytes
 * @param encoding - Output form, compressed by default
 * @returns {Uint8Array} The public key as SEC1 bytes
 * @throws {RangeError} When the key is out of range
 */
export function publicKeyOf(privateKey: Uint8Array, encoding: PointEncoding = {}): Uint8Array {
  assertPrivateKey(privateKey);
  return Uint8Array.fromHex(multiplyGenerator(privateKey.toHex(), encoding));
}

/**
 * Decodes a SEC1 public key under one error.
 * @param publicKey - SEC1 hex, compressed or not, with or without 0x
 * @param encoding - Output form, compressed by default
 * @returns {Uint8Array} The same point as SEC1 bytes
 * @throws {RangeError} When the key is no SEC1 point
 */
export function decodePublicKey(publicKey: string, encoding: PointEncoding = {}): Uint8Array {
  try {
    return Uint8Array.fromHex(convertPoint(publicKey.replace(/^0x/iu, ""), encoding));
  } catch {
    throw new RangeError(INVALID_PUBLIC_KEY);
  }
}

/**
 * Signs a digest that's already hashed, with k from RFC 6979.
 * @param digest - The digest, read up to 32 bytes
 * @param privateKey - 32 bytes
 * @returns {RecoverableSignature} The signature and its recovery id
 * @throws {RangeError} When the key is out of range
 */
export function signDigest(digest: Uint8Array, privateKey: Uint8Array): RecoverableSignature {
  assertPrivateKey(privateKey);
  const { signature, recovery } = sign(privateKey.toHex(), { digest: digestHex(digest) });
  return { signature: Uint8Array.fromHex(signature), recovery };
}

/**
 * Checks ECDSA over a digest that's already hashed.
 * @param signature - 64 bytes, r then s
 * @param check - Digest, key and the low-S rule
 * @returns {boolean} False for any unreadable input too
 */
export function verifyDigest(signature: Uint8Array, check: Readonly<EcdsaCheck>): boolean {
  const { digest, publicKey, lowS } = check;
  try {
    return verify(signature.toHex(), {
      digest: digestHex(digest),
      publicKey: publicKey.toHex(),
      lowS,
    });
  } catch {
    return false;
  }
}

/**
 * Recovers the key behind ECDSA. Every well formed signature gives one, so compare it.
 * @param signature - 64 bytes, r then s
 * @param options - Digest, recovery id and output form
 * @returns {Uint8Array} SEC1 bytes, compressed by default
 * @throws {RangeError} When r and s recover no key
 */
export function recoverKey(signature: Uint8Array, options: Readonly<EcdsaRecovery>): Uint8Array {
  const { digest, recovery, compressed } = options;
  return Uint8Array.fromHex(
    recoverPublicKey(signature.toHex(), { digest: digestHex(digest), recovery, compressed }),
  );
}

/**
 * Every key a bare signature may come from. Without a recovery id r leaves two of them, four when
 * it wrapped past the curve order, and an address tells which one signed.
 * @param signature - 64 bytes, r then s
 * @param digest - What was signed
 * @returns {Uint8Array[]} Compressed SEC1 keys
 */
export function candidateKeys(signature: Uint8Array, digest: Uint8Array): Uint8Array[] {
  return [0, 1, 2, 3].flatMap((recovery) => {
    try {
      return [recoverKey(signature, { digest, recovery })];
    } catch {
      return [];
    }
  });
}
