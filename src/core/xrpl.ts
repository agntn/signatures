import { base58 } from "@agntn/encodings/base58";
import { hash160 } from "@agntn/hashes/ripemd160";
import { sha512 } from "@agntn/hashes/sha2";
import { equalBytes } from "./bytes.ts";
import { readStrictDer, writeDer } from "./der.ts";
import { candidateKeys, decodePublicKey, signDigest, verifyDigest } from "./ecdsa.ts";
import { signEd25519, verifyEd25519 } from "./ed25519.ts";
import { messageBytes, type Message } from "./message.ts";
import { assertVerification, readPrivateKey, type Verification } from "./options.ts";
import { SIGNATURE_BYTES, readHex } from "./text.ts";

/** Curves an XRP Ledger key can sit on. */
export type Scheme = "secp256k1" | "ed25519";

/** The key that signs and its curve. */
export interface SignOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
  /** Default: secp256k1, what rippled proposes. */
  readonly scheme?: Scheme;
}

/** A signature read by its shape: DER belongs to secp256k1, 64 bytes to Ed25519. */
interface XrplSignature {
  readonly scheme: Scheme;
  /** 64 bytes. */
  readonly compact: Uint8Array;
}

/** An ed25519 key as XRPL writes it, 33 bytes behind `ED`, or the bare 32. */
const ED25519_KEY = /^(?:0x)?(?:ed)?([0-9a-f]{64})$/iu;

/** Version byte of a classic address, the one that makes it start with `r`. */
const ACCOUNT_VERSION = 0x00;

/** Longest classic address: base58 of 25 bytes. */
const MAX_ADDRESS_LENGTH = 35;

/**
 * Hashes a message by SHA-512Half, the first 32 bytes of SHA-512, which secp256k1 keys sign.
 * Ed25519 keys sign the message itself.
 * @param message - Text or bytes
 * @returns {Uint8Array} The 32 bytes ECDSA signs
 * @throws {TypeError} When the message is neither text nor bytes
 */
export function hash(message: Message): Uint8Array {
  return sha512(messageBytes(message)).slice(0, 32);
}

/**
 * Tells the curve of a signature by its shape.
 * @param signature - Hex, DER on secp256k1 or 64 bytes on Ed25519
 * @returns {XrplSignature | undefined} Curve and bytes, undefined for text that is neither
 */
function parse(signature: string): XrplSignature | undefined {
  const bytes = readHex(signature);
  if (bytes === undefined) return undefined;
  const compact = readStrictDer(bytes);
  if (compact !== undefined) return { scheme: "secp256k1", compact };
  return bytes.length === SIGNATURE_BYTES ? { scheme: "ed25519", compact: bytes } : undefined;
}

/**
 * Reads the key hash out of a classic address.
 * @param address - The `r...` address
 * @returns {Uint8Array} 20 bytes
 * @throws {RangeError} When the text is no classic address
 */
function readAddress(address: string): Uint8Array {
  if (address.length <= MAX_ADDRESS_LENGTH) {
    try {
      const bytes = base58.decode(address, { alphabet: "ripple", check: true });
      if (bytes.length === 21 && bytes[0] === ACCOUNT_VERSION) return bytes.subarray(1);
    } catch {
      /** Falls through to the one error every misread address gets. */
    }
  }
  throw new RangeError("An XRP Ledger address is base58 that starts with r, checksum included");
}

/**
 * Refuses text that is neither signature XRP Ledger wallets write.
 * @param signature - Signature text
 * @throws {TypeError} Unless it is hex of strict DER, or of 64 bytes
 */
export function assertSignature(signature: string): void {
  if (parse(signature) !== undefined) return;
  throw new TypeError("XRPL signature must be hex: DER on secp256k1, 64 bytes on ed25519");
}

/**
 * Reads the curve of a key.
 * @param scheme - Option value
 * @returns {Scheme} The curve, secp256k1 when left out
 * @throws {RangeError} When it is neither curve
 */
export function readScheme(scheme: Scheme = "secp256k1"): Scheme {
  if (scheme === "secp256k1" || scheme === "ed25519") return scheme;
  throw new RangeError(`XRPL signs by secp256k1 or ed25519, not ${JSON.stringify(scheme)}`);
}

/**
 * Signs like `sign` in ripple-keypairs: secp256k1 as DER over the SHA-512Half of the message,
 * Ed25519 over the message itself.
 * @param message - Text or bytes
 * @param options - The private key as raw bytes, and its curve
 * @returns {string} DER on secp256k1, 64 bytes on Ed25519, as hex
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the key is out of range or the scheme is neither curve
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey, scheme })");
  if (readScheme(options.scheme) === "ed25519") {
    return signEd25519(messageBytes(message), privateKey).toHex();
  }
  return writeDer(signDigest(hash(message), privateKey).signature).toHex();
}

/**
 * Checks a signature against the public key of its signer, whose form tells the curve.
 * @param message - The signed message
 * @param signed - Curve and bytes of the signature
 * @param publicKey - SEC1 hex, or an ed25519 key with or without its `ED` byte
 * @returns {boolean} Whether the key signed it
 */
function checkKey(message: Message, signed: XrplSignature | undefined, publicKey: string): boolean {
  const digits = ED25519_KEY.exec(publicKey)?.[1];
  if (digits !== undefined) {
    const check = { message: messageBytes(message), publicKey: Uint8Array.fromHex(digits) };
    return signed?.scheme === "ed25519" && verifyEd25519(signed.compact, check);
  }
  const check = { digest: hash(message), publicKey: decodePublicKey(publicKey), lowS: true };
  return signed?.scheme === "secp256k1" && verifyDigest(signed.compact, check);
}

/**
 * Checks a signature like `verify` in ripple-keypairs, or against a classic address. An address
 * only hashes the key, so it settles secp256k1, where the signature gives the key back.
 * @param message - The signed message
 * @param options - The signature as hex, and who should have made it
 * @returns {boolean} Whether they did; false for a signature that does not read or a high s
 * @throws {TypeError} When the options name no signature or not exactly one signer, or an Ed25519
 * signature comes with an address alone
 * @throws {RangeError} When the address does not read, or the public key is on neither curve
 */
export function verify(message: Message, options: Verification): boolean {
  assertVerification(options, "verify(message, { signature, publicKey })");
  const signed = parse(options.signature);
  if (options.address === undefined) return checkKey(message, signed, options.publicKey);
  const account = readAddress(options.address);
  if (signed === undefined) return false;
  if (signed.scheme === "ed25519") {
    throw new TypeError(
      "An ed25519 signature names no key and an XRPL address is a hash, so pass publicKey",
    );
  }
  const { compact } = signed;
  const digest = hash(message);
  return candidateKeys(compact, digest).some(
    (publicKey) =>
      equalBytes(hash160(publicKey), account) &&
      verifyDigest(compact, { digest, publicKey, lowS: true }),
  );
}
