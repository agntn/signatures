/* `personal_sign`, which Ethereum defined in EIP-191 and TRON copied under its own preamble. */

import { keccak256 } from "@agntn/hashes/keccak";
import { accountOf } from "./accounts.ts";
import { concatBytes } from "./bytes.ts";
import { messageBytes, type Message } from "./message.ts";
import { assertVerification, readPrivateKey, readSignature, type Verification } from "./options.ts";
import {
  recoverSigner,
  signRecoverable,
  signerTest,
  verifyRecoverable,
  type Signer,
} from "./recoverable.ts";

/** How one chain family frames a message and writes its accounts. */
export interface PersonalDialect {
  /** First line of what gets hashed, 0x19 included. */
  readonly preamble: string;
  readonly readAddress: (address: string) => Uint8Array;
  readonly writeAddress: (account: Uint8Array) => string;
}

/** The key that signs. */
export interface SignOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
}

/** The signature to recover its signer from. */
export interface RecoverOptions {
  /** 65 bytes of `r||s||v` as hex, with or without 0x. */
  readonly signature: string;
}

/**
 * Hashes a message behind the preamble and its length in decimal.
 * @param message - Text or bytes
 * @param dialect - Whose preamble to use
 * @returns {Uint8Array} The 32 bytes ECDSA signs
 */
export function hashPersonal(message: Message, dialect: PersonalDialect): Uint8Array {
  const bytes = messageBytes(message);
  const head = new TextEncoder().encode(`${dialect.preamble}${bytes.length}`);
  return keccak256(concatBytes(head, bytes));
}

/**
 * Signs a message under a preamble.
 * @param message - Text or bytes
 * @param options - The caller's sign options
 * @param dialect - Whose preamble to use
 * @returns {string} 65 bytes of `r||s||v` as 0x hex
 */
export function signPersonal(
  message: Message,
  options: SignOptions,
  dialect: PersonalDialect,
): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey })");
  return signRecoverable(hashPersonal(message, dialect), privateKey);
}

/**
 * Recovers who signed a message under a preamble.
 * @param message - The signed message
 * @param options - The caller's recover options
 * @param dialect - Whose preamble and addresses to use
 * @returns {Signer} The key and its address
 */
export function recoverPersonal(
  message: Message,
  options: RecoverOptions,
  dialect: PersonalDialect,
): Signer {
  const signature = readSignature(options, "recover(message, { signature })");
  const publicKey = recoverSigner(hashPersonal(message, dialect), signature);
  return { publicKey: publicKey.toHex(), address: dialect.writeAddress(accountOf(publicKey)) };
}

/**
 * Checks a signature made under a preamble.
 * @param message - The signed message
 * @param options - The caller's verify options
 * @param dialect - Whose preamble and addresses to use
 * @returns {boolean} Whether the signer made it
 */
export function verifyPersonal(
  message: Message,
  options: Verification,
  dialect: PersonalDialect,
): boolean {
  assertVerification(options, "verify(message, { signature, address })");
  const signedBy = signerTest(options, dialect.readAddress);
  const digest = hashPersonal(message, dialect);
  return verifyRecoverable({ digest, signature: options.signature, signedBy });
}
