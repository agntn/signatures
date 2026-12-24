import type {
  RecoveredSigner,
  RecoverOptions,
  Signable,
  SignatureFormat,
  SignOptions,
  VerifyOptions,
} from "./format.ts";
import { assertOptions, readSignature } from "./options.ts";
import { create, resolve } from "./registry.ts";

/** The chain a message belongs to, and its format when the chain has more than one. */
interface ChainChoice {
  /** Chain name, one of `chains()`. */
  readonly chain: string;
  /** Registry key. Left out, the chain, the message and the signature pick it. */
  readonly format?: string;
}

/** The chain, the private key and what the chain's format takes next to them. */
export type ChainSignOptions = SignOptions & ChainChoice;

/** The chain, the signature and who should have made it. */
export type ChainVerifyOptions = VerifyOptions & ChainChoice;

/** The chain and the signature to recover its signer from. */
export type ChainRecoverOptions = RecoverOptions & ChainChoice;

/**
 * Finds the format of a call.
 * @param message - What is signed
 * @param choice - The caller's options
 * @param signature - The signature, when the call has one
 * @returns {SignatureFormat} The named format, or the one that fits
 * @throws {TypeError} When the options name no chain
 * @throws {RangeError} When the chain or the format is unknown, or the two don't go together
 */
function formatOf(message: Signable, choice: ChainChoice, signature?: string): SignatureFormat {
  assertOptions(choice, "{ chain, ... }");
  const { chain, format }: { chain: unknown; format?: string } = choice ?? {};
  if (typeof chain !== "string") throw new TypeError('Name the chain: { chain: "bitcoin", ... }');
  if (format === undefined) return resolve({ chain, message, signature });
  const named = create(format);
  if (named.info().chains.includes(chain)) return named;
  throw new RangeError(`${chain} signs nothing in ${format}`);
}

/**
 * Signs a message the way wallets on a chain do.
 * @param message - Text or bytes, or typed data on an EVM chain and TRON
 * @param options - The chain, the private key as raw bytes, and the settings of its format
 * @returns {string} The signature as those wallets print it
 * @throws {TypeError} When an option is missing, has the wrong type or belongs to another format
 * @throws {RangeError} When the chain is unknown or a value is out of range
 */
export function sign(message: Signable, options: ChainSignOptions): string {
  const target = formatOf(message, options);
  const { format: _format, ...rest } = options;
  return target.sign(message, rest);
}

/**
 * Checks a signature against the address or the public key of its signer.
 * @param message - The signed input
 * @param options - The chain, the signature and one of `address` and `publicKey`
 * @returns {boolean} Whether they made it; false for a signature that does not read
 * @throws {TypeError} When an option is missing or belongs to another format, or the answer takes
 * more than was given, like a key where the address only hashes one
 * @throws {RangeError} When the chain is unknown, or the address or the key does not read
 */
export function verify(message: Signable, options: ChainVerifyOptions): boolean {
  const signature = readSignature(options, "verify(message, { chain, signature, address })");
  const target = formatOf(message, options, signature);
  const { format: _format, ...rest } = options;
  return target.verify(message, rest);
}

/**
 * Recovers who signed a message, on the chains whose signatures tell: Bitcoin and its forks, EVM
 * chains and TRON.
 * @param message - The signed input
 * @param options - The chain, the signature, and the network to write the address for
 * @returns {RecoveredSigner} The key and its address. Any signature recovers some key, so compare it
 * @throws {TypeError} When the signature is malformed, or gives no signer back on this chain
 * @throws {RangeError} When the chain is unknown or the signature recovers no key
 */
export function recover(message: Signable, options: ChainRecoverOptions): RecoveredSigner {
  const signature = readSignature(options, "recover(message, { chain, signature })");
  const target = formatOf(message, options, signature);
  const { format: _format, ...rest } = options;
  return target.recover(message, rest);
}
