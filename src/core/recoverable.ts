/* The r||s||v signature Ethereum wallets write over a 32-byte digest, which TRON took over. */

import { accountOf, writeEvmAddress, writeTronAddress } from "./accounts.ts";
import { concatBytes, equalBytes } from "./bytes.ts";
import { candidateKeys, decodePublicKey, recoverKey, signDigest, verifyDigest } from "./ecdsa.ts";
import { readSignature, type Signatory } from "./options.ts";
import { SIGNATURE_BYTES, readHex } from "./text.ts";

/** Ethereum writes v as 27 or 28; `personal_sign` took the offset from Bitcoin. */
const V_OFFSET = 27;

/** Top bit of s, zero in every signature with a low s, where EIP-2098 keeps the recovery id. */
const PARITY_BIT = 0x80;

/** Bytes of the digest `ecrecover` takes. */
const DIGEST_BYTES = 32;

/** The signature, and whose addresses to answer in. */
export interface EcrecoverOptions {
  /** 65 bytes of `r||s||v` as hex, with or without 0x. */
  readonly signature: string;
  /** `tron` writes the address in TRON's base58. Default: ethereum. */
  readonly chain?: "ethereum" | "tron";
}

/** Who a signature comes from. */
export interface Signer {
  /** Uncompressed SEC1 hex. */
  readonly publicKey: string;
  readonly address: string;
}

/** A signature taken apart. */
interface ParsedSignature {
  /** 64 bytes, r then s. */
  readonly compact: Uint8Array;
  /** 0 or 1, missing when the signature came without v. */
  readonly recovery?: number;
}

/** A signature over a digest, and who should have made it. */
interface RecoverableCheck {
  readonly digest: Uint8Array;
  readonly signature: string;
  /** Tells whether an uncompressed SEC1 key is the expected signer's. */
  readonly signedBy: (publicKey: Uint8Array) => boolean;
}

/**
 * Reads 64 bytes, `r||s` or the compact form of EIP-2098. A set parity bit can only be the second.
 * A clear one leaves both open, so the recovery id stays unknown.
 * @param bytes - The 64 bytes
 * @returns {ParsedSignature} r and s, and recovery id 1 where the parity bit says so
 */
function parseCompact(bytes: Uint8Array): ParsedSignature {
  const top = bytes[SIGNATURE_BYTES / 2] ?? 0;
  if (top < PARITY_BIT) return { compact: bytes };
  return { compact: bytes.with(SIGNATURE_BYTES / 2, top - PARITY_BIT), recovery: 1 };
}

/**
 * Takes a signature apart.
 * @param signature - 65 bytes of `r||s||v` as hex, `v` as 27, 28, 0 or 1; or 64 bytes, bare or as
 * EIP-2098 packs them
 * @returns {ParsedSignature} r and s, and the recovery id when the signature names one
 * @throws {TypeError} When the length is off or v is out of range
 */
export function parseRecoverable(signature: string): ParsedSignature {
  const bytes = readHex(signature);
  if (bytes?.length !== SIGNATURE_BYTES && bytes?.length !== SIGNATURE_BYTES + 1) {
    throw new TypeError("Signature must be 65 bytes of r||s||v as hex");
  }
  const compact = bytes.subarray(0, SIGNATURE_BYTES);
  const v = bytes[SIGNATURE_BYTES];
  if (v === undefined) return parseCompact(bytes);
  const recovery = v >= V_OFFSET ? v - V_OFFSET : v;
  if (recovery > 1) throw new TypeError("Signature v must be 27, 28, 0 or 1");
  return { compact, recovery };
}

/**
 * Signs a digest and puts v last, the form ethers, viem and TronWeb read.
 * @param digest - 32 bytes
 * @param privateKey - 32 bytes
 * @returns {string} 65 bytes of `r||s||v` as 0x hex, v 27 or 28
 * @throws {RangeError} When the key is out of range
 */
export function signRecoverable(digest: Uint8Array, privateKey: Uint8Array): string {
  const { signature, recovery } = signDigest(digest, privateKey);
  return `0x${concatBytes(signature, Uint8Array.of(V_OFFSET + recovery)).toHex()}`;
}

/**
 * Recovers the key behind `r||s||v` over a digest, as `ecrecover` does. Any input gives some key.
 * @param digest - The 32-byte digest that was signed
 * @param signature - 65 bytes of `r||s||v` as hex
 * @returns {Uint8Array} The uncompressed SEC1 key
 * @throws {TypeError} When the digest or the signature has the wrong length or v is out of range
 * @throws {RangeError} When r and s recover no key
 */
export function recoverSigner(digest: Uint8Array, signature: string): Uint8Array {
  if (digest.length !== DIGEST_BYTES) throw new TypeError("Digest must be 32 bytes");
  const { compact, recovery } = parseRecoverable(signature);
  if (recovery === undefined) {
    throw new TypeError("Signature carries no v, so it names no signer; check it against a key");
  }
  try {
    return recoverKey(compact, { digest, recovery, compressed: false });
  } catch {
    throw new RangeError("Signature recovers no public key");
  }
}

/**
 * Recovers who signed a bare digest, what Solidity's `ecrecover` does.
 * @param digest - The 32 bytes that were signed
 * @param options - The signature, and the chain whose address to write
 * @returns {Signer} The key and its address. Any signature recovers some key, so compare it
 * @throws {TypeError} When the digest or the signature has the wrong length or v is out of range
 * @throws {RangeError} When r and s recover no key
 */
export function ecrecover(digest: Uint8Array, options: EcrecoverOptions): Signer {
  const signature = readSignature(options, "ecrecover(digest, { signature })");
  const publicKey = recoverSigner(digest, signature);
  const account = accountOf(publicKey);
  const address = options.chain === "tron" ? writeTronAddress(account) : writeEvmAddress(account);
  return { publicKey: publicKey.toHex(), address };
}

/**
 * Checks a signature against a signer. A wrong v fails, and so does s above half the order, which
 * no wallet writes since EIP-2.
 * @param check - Digest, signature and the test the signer has to pass
 * @returns {boolean} Whether the expected signer made it, false for an unreadable signature too
 */
export function verifyRecoverable(check: Readonly<RecoverableCheck>): boolean {
  const { digest, signature, signedBy } = check;
  let keys: readonly Uint8Array[];
  let parsed: ParsedSignature;
  try {
    parsed = parseRecoverable(signature);
    keys =
      parsed.recovery === undefined
        ? candidateKeys(parsed.compact, digest)
        : [recoverSigner(digest, signature)];
  } catch {
    return false;
  }
  const { compact } = parsed;
  return keys.some(
    (key) =>
      signedBy(decodePublicKey(key.toHex(), { compressed: false })) &&
      verifyDigest(compact, { digest, publicKey: key, lowS: true }),
  );
}

/**
 * Turns the expected signer into a test on a recovered key.
 * @param signatory - Public key as SEC1 hex, or an address
 * @param readAddress - Reads the address form of the chain into its 20-byte account
 * @returns {(publicKey: Uint8Array) => boolean} True for the uncompressed key of that signer
 * @throws {RangeError} When the key is no SEC1 point, or the address does not read
 */
export function signerTest(
  signatory: Signatory,
  readAddress: (address: string) => Uint8Array,
): (publicKey: Uint8Array) => boolean {
  if (signatory.address !== undefined) {
    const account = readAddress(signatory.address);
    return (publicKey) => equalBytes(accountOf(publicKey), account);
  }
  const expected = decodePublicKey(signatory.publicKey, { compressed: false });
  return (publicKey) => equalBytes(publicKey, expected);
}
