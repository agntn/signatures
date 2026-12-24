import { readEvmAddress, readTronAddress, writeEvmAddress } from "../core/accounts.ts";
import { matchAddress, readPayee } from "../core/bip137.ts";
import { BITCOIN_CHAINS, type BitcoinChainName, type Network } from "../core/bitcoin-address.ts";
import type { RecoveredSigner } from "../core/format.ts";
import { ecrecover } from "../core/recoverable.ts";
import { create, resolve } from "../core/registry.ts";
import { hashTypedData, type TypedData } from "../core/typed-data.ts";
import {
  DIGEST_PATTERN,
  HEADER_ADDRESS_TYPES,
  MAX_ADDRESS_LENGTH,
  MAX_CHAIN_LENGTH,
  MAX_PUBLIC_KEY_LENGTH,
  MAX_SIGNATURE_LENGTH,
  MAX_TYPED_DATA_LENGTH,
  MONERO_SIGNING_KEYS,
  NETWORKS,
  PRIVATE_KEY_PATTERN,
  SCHEMES,
} from "../tool-contract.ts";
import {
  boundedString,
  hexArgument,
  isUnset,
  optionalChoice,
  optionalFlag,
  optionalIndex,
  optionalString,
  requiredString,
} from "./arguments.ts";
import { result, type ToolResult } from "./results.ts";

/** A signature, without the private key or the message. */
export interface SignatureDetails {
  chain: string;
  /** Registry key of the format, such as `bip137`. */
  format: string;
  signature: string;
  /** Hex, in the form `signatures_message_verify` takes. */
  publicKey: string;
}

/** The verdict on a signature. */
export interface VerificationDetails {
  chain: string;
  /** Registry key of the format the signature read in. */
  format: string;
  valid: boolean;
}

/** Recovered signer, compared with an address when one was given. */
export interface SignerDetails {
  chain: string;
  /** Network the address is written for, on the Bitcoin family. */
  network?: Network;
  /** What the signature covers. */
  signed: "message" | "typedData" | "digest";
  /** Digest the typed data hashed to, as hex; missing for the other two. */
  digest?: string;
  publicKey: string;
  /** Address type the header of a Core style signature names. */
  addressType?: string;
  address: string;
  /** Whether the given address belongs to the recovered key; absent without an address. */
  matches?: boolean;
  /** Address type the given address matched, SegWit included under a P2PKH header. */
  matchedType?: string;
}

/** Arguments of a tool, raw until its executor checks them. */
type Arguments<Name extends string> = Readonly<Partial<Record<Name, unknown>>>;

/** Arguments of `signatures_message_sign`. */
export type SignMessageArguments = Arguments<
  | "chain"
  | "message"
  | "privateKey"
  | "addressType"
  | "compressed"
  | "scheme"
  | "prefix"
  | "signingKey"
  | "account"
  | "addressIndex"
>;

/** Arguments of `signatures_message_verify`. */
export type VerifyMessageArguments = Arguments<
  "chain" | "message" | "signature" | "address" | "publicKey" | "prefix" | "signingKey"
>;

/** Arguments of `signatures_message_recover`. */
export type RecoverSignerArguments = Arguments<
  "chain" | "message" | "typedData" | "digest" | "signature" | "address" | "network"
>;

/**
 * Reads the chain name in any letter case; the registry tells whether it knows it.
 * @param value - Raw argument
 * @returns {string} The name as the registry writes it
 */
function readChain(value: unknown): string {
  return boundedString(value, { name: "chain", maximum: MAX_CHAIN_LENGTH }).trim().toLowerCase();
}

/**
 * Reads which Monero key signs or should have signed.
 * @param value - Raw argument
 * @returns {string | undefined} spend or view, undefined when left out
 */
function readSigningKey(value: unknown): string | undefined {
  return optionalChoice(value, { name: "signingKey", allowed: MONERO_SIGNING_KEYS });
}

/**
 * Reads the signature text; its format tells whether it reads.
 * @param value - Raw argument
 * @returns {string} The text without the whitespace a copy drags along
 */
function readSignature(value: unknown): string {
  return boundedString(value, { name: "signature", maximum: MAX_SIGNATURE_LENGTH }).trim();
}

/**
 * Reads the address the signer should hold.
 * @param value - Raw argument
 * @returns {string | undefined} The address, undefined when left out
 */
function readExpectedAddress(value: unknown): string | undefined {
  if (isUnset(value)) return undefined;
  return boundedString(value, { name: "address", maximum: MAX_ADDRESS_LENGTH }).trim();
}

/**
 * Signs a message in the form the wallets of a chain print.
 * @param args - Chain, message, private key as hex and the settings of the chain's format
 * @returns {ToolResult<SignatureDetails>} The signature and the public key it checks under
 */
export function signMessage(args: SignMessageArguments): ToolResult<SignatureDetails> {
  const chain = readChain(args.chain);
  const message = requiredString(args.message, "message");
  const format = resolve({ chain, message });
  const digits = hexArgument(args.privateKey, {
    name: "privateKey",
    pattern: PRIVATE_KEY_PATTERN,
    shape: "32 bytes",
  });
  const options = {
    chain,
    privateKey: Uint8Array.fromHex(digits),
    addressType: optionalChoice(args.addressType, {
      name: "addressType",
      allowed: HEADER_ADDRESS_TYPES,
    }),
    compressed: optionalFlag(args.compressed, "compressed"),
    scheme: optionalChoice(args.scheme, { name: "scheme", allowed: SCHEMES }),
    prefix: optionalString(args.prefix, "prefix"),
    signingKey: readSigningKey(args.signingKey),
    account: optionalIndex(args.account, "account"),
    addressIndex: optionalIndex(args.addressIndex, "addressIndex"),
  };
  const signature = format.sign(message, options);
  const publicKey = format.publicKey(options);
  const { name, label } = format.info();
  return result([`Signature: ${signature}`, `Public key: ${publicKey}`, `Format: ${label}`], {
    chain,
    format: name,
    signature,
    publicKey,
  });
}

/**
 * Verifies a message signature. Text that is no signature on the chain throws, so it never reads
 * as a verdict; one that recovers no key is invalid, as in Bitcoin Core.
 * @param args - Chain, message, signature and exactly one of address and public key
 * @returns {ToolResult<VerificationDetails>} The verdict
 */
export function verifyMessage(args: VerifyMessageArguments): ToolResult<VerificationDetails> {
  const chain = readChain(args.chain);
  const message = requiredString(args.message, "message");
  const signature = readSignature(args.signature);
  if (isUnset(args.address) === isUnset(args.publicKey)) {
    throw new TypeError("Pass exactly one of address and publicKey");
  }
  const format = resolve({ chain, message, signature });
  format.assertSignature(signature, chain);
  const address = readExpectedAddress(args.address);
  const signer =
    address === undefined
      ? {
          publicKey: boundedString(args.publicKey, {
            name: "publicKey",
            maximum: MAX_PUBLIC_KEY_LENGTH,
          }).trim(),
        }
      : { address };
  const settings = {
    prefix: optionalString(args.prefix, "prefix"),
    signingKey: readSigningKey(args.signingKey),
  };
  const valid = format.verify(message, { chain, signature, ...settings, ...signer });
  const { name, label } = format.info();
  return result([`Signature is ${valid ? "valid" : "invalid"} (${label})`], {
    chain,
    format: name,
    valid,
  });
}

/** What a recover call reads the signature against. */
type SignedInput =
  | { readonly signed: "message"; readonly message: string }
  | { readonly signed: "typedData"; readonly typedData: Readonly<TypedData> }
  | { readonly signed: "digest"; readonly digest: Uint8Array };

/**
 * Tells typed data from any other JSON, so the error names the shape and not a missing field.
 * @param value - Parsed JSON
 * @returns {boolean} True for an object with types, primaryType, domain and message
 */
function isTypedData(value: unknown): value is TypedData {
  if (typeof value !== "object" || value === null) return false;
  const field = (name: string): unknown =>
    Object.hasOwn(value, name) ? Reflect.get(value, name) : undefined;
  const objects = ["types", "domain", "message"].map((name) => field(name));
  return (
    typeof field("primaryType") === "string" &&
    objects.every((part) => typeof part === "object" && part !== null && !Array.isArray(part))
  );
}

/**
 * Reads typed data from JSON.
 * @param value - Raw argument
 * @returns {TypedData} The typed data, its types not checked yet
 * @throws {TypeError} When it is no JSON of that shape
 */
function readTypedData(value: unknown): TypedData {
  const text = boundedString(value, { name: "typedData", maximum: MAX_TYPED_DATA_LENGTH });
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new TypeError("typedData must be JSON");
  }
  if (isTypedData(parsed)) return parsed;
  throw new TypeError("typedData must be an object with types, primaryType, domain and message");
}

/**
 * Takes exactly one of the message, the typed data and the digest. A blank message is a message,
 * so it counts only when nothing else is there.
 * @param args - Raw arguments
 * @returns {SignedInput} What was signed
 * @throws {TypeError} When none or more than one is given
 */
function readSignedInput(args: RecoverSignerArguments): SignedInput {
  const { message, typedData, digest } = args;
  const others = [typedData, digest].filter((value) => !isUnset(value));
  const hasMessage = others.length === 0 ? message !== undefined : !isUnset(message);
  if (others.length + Number(hasMessage) !== 1) {
    throw new TypeError("Pass exactly one of message, typedData and digest");
  }
  if (hasMessage) return { signed: "message", message: requiredString(message, "message") };
  if (!isUnset(typedData)) return { signed: "typedData", typedData: readTypedData(typedData) };
  const digits = hexArgument(digest, {
    name: "digest",
    pattern: DIGEST_PATTERN,
    shape: "32 bytes",
  });
  return { signed: "digest", digest: Uint8Array.fromHex(digits) };
}

/**
 * The digest behind typed data, or the one the caller passed.
 * @param input - Typed data or digest
 * @param chain - Chain it was signed for
 * @returns {Uint8Array} 32 bytes
 * @throws {TypeError} When the chain signs neither, or the typed data doesn't fit its types
 */
function readDigest(input: Exclude<SignedInput, { signed: "message" }>, chain: string): Uint8Array {
  const { chains } = create("eip712").info();
  if (!chains.includes(chain)) {
    throw new TypeError(`${input.signed} takes one of ${chains.join(", ")}`);
  }
  if (input.signed === "digest") return input.digest;
  return hashTypedData(input.typedData, { chain: chain === "tron" ? "tron" : "ethereum" });
}

/** Where a signer is looked up and how it is written. */
interface SignerQuery {
  readonly chain: string;
  readonly signature: string;
  readonly network: Network | undefined;
}

/**
 * Recovers the signer of whatever was signed.
 * @param input - Message, typed data or digest
 * @param query - Chain, signature and network of the address
 * @returns {RecoveredSigner & Pick<SignerDetails, "digest">} The key, its address, and the digest of typed data
 * @throws {TypeError} When the chain signs no such input or its signatures name no signer
 */
function recoverInput(
  input: SignedInput,
  query: SignerQuery,
): RecoveredSigner & Pick<SignerDetails, "digest"> {
  const { chain, signature } = query;
  if (input.signed === "message") {
    const { message } = input;
    return resolve({ chain, message, signature }).recover(message, query);
  }
  const digest = readDigest(input, chain);
  const signer = ecrecover(digest, { signature, chain: chain === "tron" ? "tron" : "ethereum" });
  return input.signed === "digest" ? signer : { ...signer, digest: digest.toHex() };
}

/**
 * Tells a chain of the Bitcoin family.
 * @param chain - Chain name
 * @returns {boolean} True when it has a Core style `signmessage`
 */
function isBitcoinChain(chain: string): chain is BitcoinChainName {
  return Object.hasOwn(BITCOIN_CHAINS, chain);
}

/**
 * Picks the network to write the address for: the one asked for, then the one the given address is
 * from. Off the Bitcoin family an address looks the same on every network, so there is none to pick.
 * @param args - Raw arguments
 * @param chain - Chain of the signature
 * @returns {Network | undefined} mainnet or testnet, undefined off the Bitcoin family
 */
function readNetwork(args: RecoverSignerArguments, chain: string): Network | undefined {
  const asked = optionalChoice(args.network, { name: "network", allowed: NETWORKS });
  if (!isBitcoinChain(chain)) return undefined;
  const expected = readExpectedAddress(args.address);
  const given = expected === undefined ? undefined : readPayee(expected, chain).network;
  return asked ?? given ?? "mainnet";
}

/**
 * Compares the recovered signer with the address it should hold.
 * @param signer - The recovered key, address and header type
 * @param expected - Address the caller passed
 * @param chain - Chain of both
 * @returns {Pick<SignerDetails, "matches" | "matchedType">} The verdict and the matched type
 * @throws {RangeError} When the address is none of the chain's
 */
function compare(
  signer: RecoveredSigner,
  expected: string,
  chain: string,
): Pick<SignerDetails, "matches" | "matchedType"> {
  if (isBitcoinChain(chain)) {
    const { publicKey, addressType = "legacy" } = signer;
    const matchedType = matchAddress({ publicKey, addressType }, expected, chain);
    return matchedType === undefined ? { matches: false } : { matches: true, matchedType };
  }
  if (chain === "tron") {
    readTronAddress(expected);
    return { matches: signer.address === expected };
  }
  return { matches: signer.address === writeEvmAddress(readEvmAddress(expected)) };
}

/**
 * Lines about a recovered signer.
 * @param details - The signer and the comparison
 * @returns {string[]} One fact each
 */
function signerLines(details: Readonly<SignerDetails>): string[] {
  const { addressType, digest, matches, matchedType } = details;
  const lines = [
    ...(digest === undefined ? [] : [`EIP-712 digest: ${digest}`]),
    `Public key: ${details.publicKey}`,
    `Address: ${details.address}${addressType === undefined ? "" : ` (${addressType})`}`,
  ];
  if (matches === undefined) return lines;
  const type = matchedType === undefined ? "" : ` (${matchedType})`;
  return [...lines, `Given address: ${matches ? `match${type}` : "no match"}`];
}

/**
 * Recovers the signer of a message, EIP-712 typed data or a digest, and says whether it holds a
 * given address. The answer's address follows the network of the given one.
 * @param args - What was signed, the chain, the signature, an address to compare and the network
 * @returns {ToolResult<SignerDetails>} The signer and the comparison
 */
export function recoverSigner(args: RecoverSignerArguments): ToolResult<SignerDetails> {
  const chain = readChain(args.chain);
  const input = readSignedInput(args);
  const signature = readSignature(args.signature);
  const expected = readExpectedAddress(args.address);
  const network = readNetwork(args, chain);
  const signer = recoverInput(input, { chain, signature, network });
  const { publicKey, address, addressType, digest } = signer;
  const details: SignerDetails = {
    chain,
    ...(network === undefined ? {} : { network }),
    signed: input.signed,
    ...(digest === undefined ? {} : { digest }),
    publicKey,
    ...(addressType === undefined ? {} : { addressType }),
    address,
    ...(expected === undefined ? {} : compare(signer, expected, chain)),
  };
  return result(signerLines(details), details);
}
