import { readEvmAddress, readTronAddress } from "./accounts.ts";
import { assertVerification, readPrivateKey, readSignature, type Verification } from "./options.ts";
import {
  ecrecover,
  signRecoverable,
  signerTest,
  verifyRecoverable,
  type EcrecoverOptions,
  type Signer,
} from "./recoverable.ts";
import { hashTypedData, type HashOptions, type TypedData } from "./typed-data.ts";

/** The key that signs, and the chain whose rules the data follows. */
export interface SignOptions extends HashOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
}

/**
 * The signature, who should have made it, and the chain whose rules the data and the address
 * follow. Left out, a `T...` address says tron and anything else ethereum.
 */
export type VerifyOptions = Verification & HashOptions;

/**
 * Signs typed data like `eth_signTypedData_v4`.
 * @param typedData - Types, primary type, domain and message
 * @param options - The private key as raw bytes, and `chain: "tron"` for TIP-712
 * @returns {string} 65 bytes of `r||s||v` as 0x hex
 * @throws {TypeError} When the private key is not bytes, or the data does not fit its types
 * @throws {RangeError} When the key or an integer is out of range
 */
export function sign(typedData: Readonly<TypedData>, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(typedData, { privateKey })");
  return signRecoverable(hashTypedData(typedData, { chain: options.chain }), privateKey);
}

/**
 * Recovers who signed typed data.
 * @param typedData - The signed data
 * @param options - The signature, and the chain whose rules the data and the address follow
 * @returns {Signer} The key and its address. Any signature recovers some key, so compare it
 * @throws {TypeError} When the signature is not 65 bytes of hex or the data does not fit its types
 * @throws {RangeError} When `r` and `s` recover no key
 */
export function recover(typedData: Readonly<TypedData>, options: EcrecoverOptions): Signer {
  readSignature(options, "recover(typedData, { signature })");
  return ecrecover(hashTypedData(typedData, { chain: options.chain }), options);
}

/**
 * Checks a typed data signature against the address or the public key of its signer.
 * @param typedData - The signed data
 * @param options - The signature, who should have made it, and the chain
 * @returns {boolean} Whether they did; false for a signature that does not read, a wrong v or a
 * high s
 * @throws {TypeError} When the options name no signature or not exactly one signer, or the data
 * does not fit its types
 * @throws {RangeError} When the address or the public key does not read, or an integer is out of
 * range
 */
export function verify(typedData: Readonly<TypedData>, options: VerifyOptions): boolean {
  assertVerification(options, "verify(typedData, { signature, address })");
  const chain = options.chain ?? (options.address?.startsWith("T") ? "tron" : "ethereum");
  const signedBy = signerTest(options, chain === "tron" ? readTronAddress : readEvmAddress);
  const digest = hashTypedData(typedData, { chain });
  return verifyRecoverable({ digest, signature: options.signature, signedBy });
}
