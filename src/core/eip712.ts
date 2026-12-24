import { readEvmAddress, readTronAddress } from "./accounts.ts";
import { assertVerification, readPrivateKey, readSignature, type Verification } from "./options.ts";
import type { SignOptions } from "./personal.ts";
import {
  ecrecover,
  signRecoverable,
  signerTest,
  verifyRecoverable,
  type EcrecoverOptions,
  type Signer,
} from "./recoverable.ts";
import { hashTypedData, type TypedData } from "./typed-data.ts";

/** The signature, who should have made it, and the chain of an address. */
export type VerifyOptions = Verification & {
  /** Left out, an address in either chain's form passes. */
  readonly chain?: "ethereum" | "tron";
};

/**
 * Picks the reader of the signer's address.
 * @param options - The caller's verify options
 * @returns {(address: string) => Uint8Array} Reads the chain's form into the 20-byte account
 */
function addressReader(options: VerifyOptions): (address: string) => Uint8Array {
  const { chain, address } = options;
  const isTron = chain === undefined ? address?.startsWith("T") === true : chain === "tron";
  return isTron ? readTronAddress : readEvmAddress;
}

/**
 * Signs typed data like `eth_signTypedData_v4`.
 * @param typedData - Types, primary type, domain and message
 * @param options - The private key as raw bytes
 * @returns {string} 65 bytes of `r||s||v` as 0x hex
 * @throws {TypeError} When the private key is not bytes, or the data does not fit its types
 * @throws {RangeError} When the key or an integer is out of range
 */
export function sign(typedData: Readonly<TypedData>, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(typedData, { privateKey })");
  return signRecoverable(hashTypedData(typedData), privateKey);
}

/**
 * Recovers who signed typed data.
 * @param typedData - The signed data
 * @param options - The signature, and the chain whose address to write
 * @returns {Signer} The key and its address. Any signature recovers some key, so compare it
 * @throws {TypeError} When the signature is not 65 bytes of hex or the data does not fit its types
 * @throws {RangeError} When `r` and `s` recover no key
 */
export function recover(typedData: Readonly<TypedData>, options: EcrecoverOptions): Signer {
  readSignature(options, "recover(typedData, { signature })");
  return ecrecover(hashTypedData(typedData), options);
}

/**
 * Checks a typed data signature against the address or the public key of its signer.
 * @param typedData - The signed data
 * @param options - The signature, who should have made it, and the chain of an address
 * @returns {boolean} Whether they did; false for a signature that does not read, a wrong v or a
 * high s
 * @throws {TypeError} When the options name no signature or not exactly one signer, or the data
 * does not fit its types
 * @throws {RangeError} When the address or the public key does not read, or an integer is out of
 * range
 */
export function verify(typedData: Readonly<TypedData>, options: VerifyOptions): boolean {
  assertVerification(options, "verify(typedData, { signature, address })");
  const signedBy = signerTest(options, addressReader(options));
  const digest = hashTypedData(typedData);
  return verifyRecoverable({ digest, signature: options.signature, signedBy });
}
