import { base32 } from "@agntn/encodings/base32";
import { crc16Xmodem } from "@agntn/hashes/crc";
import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes, equalBytes } from "./bytes.ts";
import { readEd25519Key, signEd25519, verifyEd25519 } from "./ed25519.ts";
import { messageBytes, type Message } from "./message.ts";
import { assertVerification, readPrivateKey, type Verification } from "./options.ts";
import { readBareSignature } from "./text.ts";

/** The key that signs. */
export interface SignOptions {
  /** The 32-byte Ed25519 seed. */
  readonly privateKey: Uint8Array;
}

/** What every signed message starts with before it is hashed. */
const PREAMBLE = "Stellar Signed Message:\n";

/** StrKey version byte of an account, the one that makes it start with `G`. */
const ACCOUNT_VERSION = 6 << 3;

/** An account address: 35 bytes in base32, uppercase alone and never padded. */
const ADDRESS = /^G[A-Z2-7]{55}$/u;

/**
 * Reads the public key out of an account address, which is the key behind a version and a CRC.
 * @param address - The `G...` address
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the text is no canonical account StrKey
 */
function readAddress(address: string): Uint8Array {
  if (ADDRESS.test(address)) {
    try {
      const bytes = base32.decode(address, { canonical: true });
      const body = bytes.subarray(0, -2);
      const holds = equalBytes(crc16Xmodem(body).toReversed(), bytes.subarray(-2));
      if (holds && body[0] === ACCOUNT_VERSION) return body.subarray(1);
    } catch {
      /** Falls through to the one error every misread address gets. */
    }
  }
  throw new RangeError("A Stellar account address is G and 55 more characters, checksum included");
}

/**
 * Hashes a message the way SEP-53 does: SHA-256 over the preamble and the message.
 * @param message - Text or bytes
 * @returns {Uint8Array} The 32 bytes Ed25519 signs
 * @throws {TypeError} When the message is neither text nor bytes
 */
export function hash(message: Message): Uint8Array {
  return sha256(concatBytes(new TextEncoder().encode(PREAMBLE), messageBytes(message)));
}

/**
 * Signs like `Keypair.signMessage` in the Stellar SDK.
 * @param message - Text or bytes
 * @param options - The seed as raw bytes
 * @returns {string} 64 bytes as hex
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the seed is not 32 bytes
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey })");
  return signEd25519(hash(message), privateKey).toHex();
}

/**
 * Checks a SEP-53 signature against the address or the public key of its signer.
 * @param message - The signed message
 * @param options - The signature as hex or base64, and who should have made it
 * @returns {boolean} Whether they did; false for a signature that does not read
 * @throws {TypeError} When the options name no signature, or not exactly one signer
 * @throws {RangeError} When the address or the public key does not read
 */
export function verify(message: Message, options: Verification): boolean {
  assertVerification(options, "verify(message, { signature, address })");
  const publicKey =
    options.address === undefined
      ? readEd25519Key(options.publicKey, "Stellar")
      : readAddress(options.address);
  const signature = readBareSignature(options.signature);
  const digest = hash(message);
  return signature !== undefined && verifyEd25519(signature, { message: digest, publicKey });
}
