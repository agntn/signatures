import { readEvmAddress, writeEvmAddress } from "./accounts.ts";
import type { Message } from "./message.ts";
import type { Verification } from "./options.ts";
import {
  hashPersonal,
  recoverPersonal,
  signPersonal,
  verifyPersonal,
  type PersonalDialect,
  type RecoverOptions,
  type SignOptions,
} from "./personal.ts";
import type { Signer } from "./recoverable.ts";

const ETHEREUM: PersonalDialect = {
  preamble: "\u0019Ethereum Signed Message:\n",
  readAddress: readEvmAddress,
  writeAddress: writeEvmAddress,
};

/**
 * Hashes a message the way `personal_sign` does. This is the `z` nonce recovery takes.
 * @param message - Text or bytes
 * @returns {Uint8Array} The 32 bytes ECDSA signs
 * @throws {TypeError} When the message is neither text nor bytes
 */
export function hash(message: Message): Uint8Array {
  return hashPersonal(message, ETHEREUM);
}

/**
 * Signs a message like `personal_sign`, the same on every EVM chain.
 * @param message - Text or bytes
 * @param options - The private key as raw bytes
 * @returns {string} 65 bytes of `r||s||v` as 0x hex, the form ethers and viem read
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the key is out of range
 */
export function sign(message: Message, options: SignOptions): string {
  return signPersonal(message, options, ETHEREUM);
}

/**
 * Recovers who signed a message, as `recoverMessageAddress` in viem does.
 * @param message - The signed message
 * @param options - The signature
 * @returns {Signer} The key and its address. Any signature recovers some key, so compare it
 * @throws {TypeError} When the signature is not 65 bytes of hex or v is out of range
 * @throws {RangeError} When `r` and `s` recover no key
 */
export function recover(message: Message, options: RecoverOptions): Signer {
  return recoverPersonal(message, options, ETHEREUM);
}

/**
 * Checks a `personal_sign` signature against the address or the public key of its signer.
 * @param message - The signed message
 * @param options - The signature, 65 bytes or bare `r||s`, and who should have made it
 * @returns {boolean} Whether they did; false for a signature that does not read, a wrong v or a
 * high s
 * @throws {TypeError} When the options name no signature, or not exactly one signer
 * @throws {RangeError} When the address is no Ethereum address, or the key no SEC1 point
 */
export function verify(message: Message, options: Verification): boolean {
  return verifyPersonal(message, options, ETHEREUM);
}
