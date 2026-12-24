import { blake2b } from "@agntn/hashes/blake2b";
import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes, equalBytes } from "./bytes.ts";
import { decodePublicKey, publicKeyOf, signDigest, verifyDigest } from "./ecdsa.ts";
import { ed25519PublicKey, readEd25519Key, signEd25519, verifyEd25519 } from "./ed25519.ts";
import { leb128 } from "./lengths.ts";
import { messageBytes, type Message } from "./message.ts";
import {
  assertVerification,
  readPrivateKey,
  type Signatory,
  type Verification,
} from "./options.ts";
import { SIGNATURE_BYTES, readBareSignature, readBase64 } from "./text.ts";

/** Curves a Sui key can sit on here. */
export type Scheme = "ed25519" | "secp256k1";

/** The key that signs and its curve. */
export interface SignOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
  /** Default: ed25519, what Sui wallets use. */
  readonly scheme?: Scheme;
}

/** A public key and its curve. */
interface SuiKey {
  readonly scheme: Scheme;
  /** 32 bytes on Ed25519, 33 on secp256k1. */
  readonly publicKey: Uint8Array;
}

/** A signature with the key it claims, as the Sui SDK serializes one. */
interface SuiSignature extends SuiKey {
  /** 64 bytes. */
  readonly signature: Uint8Array;
}

/** Flag byte of each curve, in front of a serialized signature and of the key an address hashes. */
const FLAGS = { ed25519: 0x00, secp256k1: 0x01 } as const;

/** Bytes of a serialized signature behind each flag, the flag counted in. */
const SERIALIZED_BYTES = { ed25519: 97, secp256k1: 98 } as const;

/** Schemes Sui knows that nothing here can check, by flag byte. */
const OTHER_SCHEMES: Readonly<Record<number, string>> = {
  2: "secp256r1",
  3: "multisig",
  5: "zkLogin",
  6: "passkey",
};

/** BCS intent of a personal message: scope `PersonalMessage`, version `V0`, app id `Sui`. */
const PERSONAL_MESSAGE_INTENT = new Uint8Array([0x03, 0x00, 0x00]);

/**
 * Hashes a message the way `signPersonalMessage` does: the intent and the message as a BCS vector,
 * through BLAKE2b-256. Ed25519 signs this digest, secp256k1 the SHA-256 of it.
 * @param message - Text or bytes
 * @returns {Uint8Array} 32 bytes
 * @throws {TypeError} When the message is neither text nor bytes
 */
export function hash(message: Message): Uint8Array {
  const bytes = messageBytes(message);
  return blake2b(concatBytes(PERSONAL_MESSAGE_INTENT, leb128(bytes.length), bytes), 32);
}

/**
 * The account of a key: BLAKE2b-256 over its flag and its bytes.
 * @param key - Curve and public key
 * @returns {Uint8Array} 32 bytes
 */
function accountOf(key: SuiKey): Uint8Array {
  return blake2b(concatBytes(Uint8Array.of(FLAGS[key.scheme]), key.publicKey), 32);
}

/**
 * Reads a serialized signature.
 * @param text - Base64 of the flag, the signature and the public key
 * @returns {SuiSignature | undefined} Its parts, undefined for text that is none
 * @throws {TypeError} When it carries a scheme nothing here can check, so it never reads as invalid
 */
function readSerialized(text: string): SuiSignature | undefined {
  const bytes = readBase64(text) ?? new Uint8Array(0);
  const other = OTHER_SCHEMES[bytes[0] ?? 0];
  if (other !== undefined && bytes.length > SIGNATURE_BYTES) {
    throw new TypeError(`A Sui ${other} signature is not checked here, only ed25519 and secp256k1`);
  }
  const scheme = bytes[0] === FLAGS.secp256k1 ? "secp256k1" : "ed25519";
  if (bytes[0] !== FLAGS[scheme] || bytes.length !== SERIALIZED_BYTES[scheme]) return undefined;
  const end = 1 + SIGNATURE_BYTES;
  return { scheme, signature: bytes.subarray(1, end), publicKey: bytes.subarray(end) };
}

/**
 * Reads a public key, whose length tells its curve.
 * @param publicKey - 32 bytes of hex for Ed25519, SEC1 hex for secp256k1
 * @returns {SuiKey} The curve and the bytes Sui hashes
 * @throws {RangeError} When the key is neither 32 bytes of hex nor a SEC1 point
 */
function readPublicKey(publicKey: string): SuiKey {
  if (/^(?:0x)?0[2-4][0-9a-f]{64,}$/iu.test(publicKey)) {
    return { scheme: "secp256k1", publicKey: decodePublicKey(publicKey) };
  }
  return { scheme: "ed25519", publicKey: readEd25519Key(publicKey, "Sui") };
}

/**
 * Reads the 32 bytes behind an address.
 * @param address - 0x and up to 64 hex digits, since Sui may drop leading zeros
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the text is no Sui address
 */
function readAddress(address: string): Uint8Array {
  const digits = /^0x([0-9a-f]{1,64})$/iu.exec(address)?.[1];
  if (digits === undefined) throw new RangeError("A Sui address is 0x and up to 64 hex digits");
  return Uint8Array.fromHex(digits.padStart(64, "0"));
}

/**
 * Puts a signature next to the key it has to check under.
 * @param signature - Signature text, serialized or bare
 * @param signatory - Who should have made it
 * @returns {SuiSignature | undefined} The parts to check, undefined when the text is no signature
 * or its key isn't the signer's
 * @throws {TypeError} When bare bytes come with an address, or the scheme is foreign
 */
function readSigned(signature: string, signatory: Signatory): SuiSignature | undefined {
  const bare = readBareSignature(signature);
  if (signatory.address === undefined) {
    const key = readPublicKey(signatory.publicKey);
    if (bare !== undefined) return { ...key, signature: bare };
    const signed = readSerialized(signature);
    return signed && equalBytes(signed.publicKey, key.publicKey) ? signed : undefined;
  }
  const account = readAddress(signatory.address);
  if (bare !== undefined) {
    throw new TypeError("64 bare bytes name no key and a Sui address is a hash, so pass publicKey");
  }
  const signed = readSerialized(signature);
  return signed && equalBytes(accountOf(signed), account) ? signed : undefined;
}

/**
 * Refuses text that is no signature this module can check.
 * @param signature - Signature text
 * @throws {TypeError} Unless it reads as a serialized signature or as 64 bare bytes
 */
export function assertSignature(signature: string): void {
  if (readBareSignature(signature) ?? readSerialized(signature)) return;
  throw new TypeError(
    "Sui signature must be base64 of a flag, 64 bytes and the public key, or 64 bytes of hex",
  );
}

/**
 * Reads the curve of a key.
 * @param scheme - Option value
 * @returns {Scheme} The curve, ed25519 when left out
 * @throws {RangeError} When it is neither curve
 */
export function readScheme(scheme: Scheme = "ed25519"): Scheme {
  if (Object.hasOwn(FLAGS, scheme)) return scheme;
  throw new RangeError(`Sui signs by ed25519 or secp256k1, not ${JSON.stringify(scheme)}`);
}

/**
 * Signs like `signPersonalMessage` in the Sui SDK.
 * @param message - Text or bytes
 * @param options - The private key as raw bytes, and its curve
 * @returns {string} Base64 of the flag, the signature and the public key, as Sui serializes them
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the key is out of range or the scheme is neither curve
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey, scheme })");
  const scheme = readScheme(options.scheme);
  const digest = hash(message);
  const [signature, publicKey] =
    scheme === "secp256k1"
      ? [signDigest(sha256(digest), privateKey).signature, publicKeyOf(privateKey)]
      : [signEd25519(digest, privateKey), ed25519PublicKey(privateKey)];
  return concatBytes(Uint8Array.of(FLAGS[scheme]), signature, publicKey).toBase64();
}

/**
 * Checks a personal message signature against the address or the public key of its signer.
 * @param message - The signed message
 * @param options - The serialized signature, or 64 bare bytes next to a public key, and who should
 * have made it
 * @returns {boolean} Whether they did; false for a signature that does not read
 * @throws {TypeError} When the options name no signature or not exactly one signer, or the answer
 * takes a scheme or a key that isn't there
 * @throws {RangeError} When the address or the public key does not read
 */
export function verify(message: Message, options: Verification): boolean {
  assertVerification(options, "verify(message, { signature, address })");
  const signed = readSigned(options.signature, options);
  if (signed === undefined) return false;
  const { scheme, signature, publicKey } = signed;
  const digest = hash(message);
  if (scheme === "ed25519") return verifyEd25519(signature, { message: digest, publicKey });
  return verifyDigest(signature, { digest: sha256(digest), publicKey, lowS: true });
}
