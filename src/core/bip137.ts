/**
 * The message signature `signmessage` prints in Bitcoin Core and its forks: base64 of a header
 * byte, then `r` and `s`. BIP137 gave the header two more ranges for SegWit addresses.
 */

import { blake256 } from "@agntn/hashes/blake256";
import {
  BITCOIN_CHAINS,
  assertKeyForm,
  holdsAddress,
  payeeOf,
  readAddress,
  writeAddress,
  type AddressedPayee,
  type BitcoinChainName,
  type KeyAddressType,
  type Network,
  type Payee,
} from "./bitcoin-address.ts";
import { concatBytes, equalBytes } from "./bytes.ts";
import { candidateKeys, decodePublicKey, recoverKey, signDigest, verifyDigest } from "./ecdsa.ts";
import { hash256 } from "./hash256.ts";
import { compactSize } from "./lengths.ts";
import { messageBytes, type Message } from "./message.ts";
import {
  assertOptions,
  assertVerification,
  readPrivateKey,
  readSignature,
  type Signatory,
} from "./options.ts";
import { SIGNATURE_BYTES, readBase64, readHex } from "./text.ts";

export type {
  BitcoinChainName as Chain,
  KeyAddressType as AddressType,
  Network,
} from "./bitcoin-address.ts";
export type { Message } from "./message.ts";
export type { Signatory } from "./options.ts";

/** Whose preamble the message is hashed behind. */
export interface HashOptions {
  /** Default: bitcoin. */
  readonly chain?: BitcoinChainName;
}

/** The key that signs and the address the header byte speaks for. */
export interface SignOptions extends HashOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
  /** Address the header names. Default: legacy, the only one Core itself writes and reads. */
  readonly addressType?: KeyAddressType;
  /** Legacy only: sign for the address of the compressed key. Default: true. */
  readonly compressed?: boolean;
}

/** The signature, and where to write the address of its signer. */
export interface RecoverOptions extends HashOptions {
  /** Base64, as the wallet printed it. */
  readonly signature: string;
  /** Network of the address in the answer. Default: mainnet. */
  readonly network?: Network;
}

/** The signature and who should have made it. */
export type VerifyOptions = Signatory & HashOptions & { readonly signature: string };

/** Who a signature comes from. */
export interface Signer {
  /** SEC1 hex, in the form the header names: compressed, or 65 bytes below header 31. */
  readonly publicKey: string;
  /** Address of that key, of the type the header names. */
  readonly address: string;
  readonly addressType: KeyAddressType;
}

/** A recovered key and the address type its header names. */
export interface HeaderSigner {
  readonly publicKey: Uint8Array;
  readonly addressType: KeyAddressType;
}

/** Which address of a key the header speaks for. */
interface KeyForm {
  readonly chain: BitcoinChainName;
  readonly addressType: KeyAddressType;
  readonly compressed: boolean;
}

/** What a signature gets read against. */
interface SignedDigest {
  readonly digest: Uint8Array;
  readonly chain: BitcoinChainName;
}

const SIGN_USAGE = "sign(message, { privateKey })";
const RECOVER_USAGE = "recover(message, { signature })";
const VERIFY_USAGE = "verify(message, { signature, address })";

/** First header of each range; the recovery id counts up from it. */
const HEADERS = { uncompressed: 27, legacy: 31, p2sh: 35, segwit: 39, last: 42 } as const;

const SHAPE = "Message signature must be 65 bytes of base64: a header byte, then r and s";

/** Prefixes BIP322 puts in front of its base64. */
const BIP322_PREFIX = /^(?:smp|ful|pof)/u;

/**
 * Reads the chain option, bitcoin when left out.
 * @param chain - Option value
 * @returns {BitcoinChainName} A chain of the table
 * @throws {RangeError} For any other name
 */
function readChain(chain: string = "bitcoin"): BitcoinChainName {
  if (Object.hasOwn(BITCOIN_CHAINS, chain)) return chain as BitcoinChainName;
  throw new RangeError(
    `No signmessage preamble for ${JSON.stringify(chain)}. Supported: ${Object.keys(BITCOIN_CHAINS).join(", ")}`,
  );
}

/**
 * Whether a chain has the SegWit addresses BIP137 headers name.
 * @param chain - Chain of the table
 * @returns {boolean} True for Bitcoin, Bitcoin Gold and Litecoin
 */
function hasSegwit(chain: BitcoinChainName): boolean {
  return "hrp" in BITCOIN_CHAINS[chain].mainnet;
}

/**
 * Hashes a message the way `signmessage` does: the preamble and the message, each behind its
 * length, through SHA-256 twice, or BLAKE-256 once on Decred. This is the `z` nonce recovery takes.
 * @param message - Text or bytes
 * @param options - The chain whose preamble to use
 * @returns {Uint8Array} The 32 bytes ECDSA signs
 */
export function hash(message: Message, options: HashOptions = {}): Uint8Array {
  assertOptions(options, "hash(message, { chain })");
  const chain = readChain(options.chain);
  const preamble = new TextEncoder().encode(BITCOIN_CHAINS[chain].preamble);
  const bytes = messageBytes(message);
  const framed = concatBytes(
    compactSize(preamble.length),
    preamble,
    compactSize(bytes.length),
    bytes,
  );
  return chain === "decred" ? blake256(framed) : hash256(framed);
}

/**
 * Reads the options that pick one address of a key, and refuses a pair no address has.
 * @param options - The caller's sign options
 * @returns {KeyForm} The chain, the address type and the form of the key
 * @throws {TypeError} When a SegWit type gets an uncompressed key
 * @throws {RangeError} When the chain has no such address type
 */
export function readKeyForm(options: Readonly<SignOptions>): KeyForm {
  const { addressType = "legacy", compressed = true } = options;
  const chain = readChain(options.chain);
  const types: readonly string[] = hasSegwit(chain) ? ["legacy", "p2sh", "segwit"] : ["legacy"];
  if (!types.includes(addressType)) {
    throw new RangeError(`${chain} signs messages for no ${JSON.stringify(addressType)} address`);
  }
  assertKeyForm(addressType, compressed);
  return { chain, addressType, compressed };
}

/**
 * Signs a message like `signmessage`.
 * @param message - Text or bytes
 * @param options - The private key as raw bytes, the chain, and the address the header names
 * @returns {string} Base64 of the header byte, `r` and `s`
 * @throws {TypeError} When the private key is not bytes, or a SegWit type gets an uncompressed key
 * @throws {RangeError} When the key is out of range, or the chain has no such address type
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, SIGN_USAGE);
  const { chain, addressType, compressed } = readKeyForm(options);
  const { signature, recovery } = signDigest(hash(message, { chain }), privateKey);
  const range = compressed ? addressType : "uncompressed";
  return concatBytes(Uint8Array.of(HEADERS[range] + recovery), signature).toBase64();
}

/**
 * Names the address type a header stands for, refusing one the chain doesn't write.
 * @param header - First byte of the signature
 * @param chain - Chain of the table
 * @returns {KeyAddressType} legacy, p2sh or segwit
 * @throws {TypeError} When the header is out of the chain's range
 */
function headerType(header: number, chain: BitcoinChainName): KeyAddressType {
  const last = hasSegwit(chain) ? HEADERS.last : HEADERS.p2sh - 1;
  if (header < HEADERS.uncompressed || header > last) {
    throw new TypeError(
      `Message signature header must be ${HEADERS.uncompressed} to ${last} on ${chain}`,
    );
  }
  if (header >= HEADERS.segwit) return "segwit";
  return header >= HEADERS.p2sh ? "p2sh" : "legacy";
}

/**
 * Refuses a signature whose prefix says BIP322, since calling it invalid here would be a lie.
 * @param signature - Signature text
 * @throws {TypeError} When it starts with smp, ful or pof
 */
function refuseBip322(signature: string): void {
  if (!BIP322_PREFIX.test(signature)) return;
  throw new TypeError("This is a BIP322 signature, which @agntn/signatures/bip322 verifies");
}

/** The base64 taken apart. */
interface ParsedSignature {
  readonly header: number;
  /** 64 bytes, r then s. */
  readonly compact: Uint8Array;
  readonly addressType: KeyAddressType;
}

/**
 * Takes the base64 apart.
 * @param signature - Base64 of 65 bytes
 * @param chain - Chain of the table
 * @returns {ParsedSignature} Its parts
 * @throws {TypeError} When it isn't 65 bytes, or the header is out of range
 */
function parse(signature: string, chain: BitcoinChainName): ParsedSignature {
  refuseBip322(signature);
  const bytes = readBase64(signature);
  const header = bytes?.[0];
  if (header === undefined || bytes?.length !== 1 + SIGNATURE_BYTES) throw new TypeError(SHAPE);
  return { header, compact: bytes.subarray(1), addressType: headerType(header, chain) };
}

/**
 * Recovers the key a header byte names. Any well formed signature recovers some key.
 * @param signature - Base64 of 65 bytes
 * @param signed - What was signed, and the chain
 * @returns {HeaderSigner} The key in the form its address hashes, and the address type
 * @throws {TypeError} When the signature does not read
 * @throws {RangeError} When `r` and `s` recover no key
 */
export function recoverHeaderSigner(
  signature: string,
  signed: Readonly<SignedDigest>,
): HeaderSigner {
  const { header, compact, addressType } = parse(signature, signed.chain);
  try {
    const publicKey = recoverKey(compact, {
      digest: signed.digest,
      recovery: (header - HEADERS.uncompressed) % 4,
      compressed: header >= HEADERS.legacy,
    });
    return { publicKey, addressType };
  } catch {
    throw new RangeError("Message signature recovers no public key");
  }
}

/**
 * Whether a signer holds an address. A SegWit header speaks for its own address type alone. The
 * ones Core writes know no SegWit, so wallets put them on every address of a compressed key.
 * @param signer - Recovered key and header type
 * @param payee - The address, from `readAddress`
 * @param chain - Chain of the table
 * @returns {boolean} Whether the signature speaks for the address
 */
function signerHolds(
  signer: Readonly<HeaderSigner>,
  payee: Readonly<Payee>,
  chain: BitcoinChainName,
): boolean {
  const speaksFor = signer.addressType === "legacy" || signer.addressType === payee.type;
  return speaksFor && holdsAddress(signer.publicKey, payee, chain);
}

/**
 * Reads a bare `r||s`, which only libraries print, as hex. 64 bytes of base64 are none: that is a
 * `signmessage` signature whose copy lost its end.
 * @param signature - Signature text
 * @returns {Uint8Array | undefined} 64 bytes, undefined for anything else
 */
function readBare(signature: string): Uint8Array | undefined {
  const bytes = readHex(signature);
  return bytes?.length === SIGNATURE_BYTES ? bytes : undefined;
}

/**
 * Every signer a bare `r||s` leaves open, in both forms an address can hash.
 * @param compact - 64 bytes, r then s
 * @param digest - What was signed
 * @returns {HeaderSigner[]} Keys that check out, s in the lower half only
 */
function bareSigners(compact: Uint8Array, digest: Uint8Array): HeaderSigner[] {
  return candidateKeys(compact, digest)
    .filter((publicKey) => verifyDigest(compact, { digest, publicKey, lowS: true }))
    .flatMap((publicKey) => [
      { publicKey, addressType: "legacy" },
      {
        publicKey: decodePublicKey(publicKey.toHex(), { compressed: false }),
        addressType: "legacy",
      },
    ]);
}

/**
 * Refuses text that is no message signature, naming what is wrong with it.
 * @param signature - Signature text
 * @param chain - Chain the signature is for, bitcoin when left out
 * @throws {TypeError} Unless it reads as base64 of 65 bytes, or as hex of a bare `r||s`
 */
export function assertSignature(signature: string, chain?: string): void {
  if (readBare(signature) === undefined) parse(signature, readChain(chain));
}

/**
 * Reads the address a message signature can speak for.
 * @param address - Address as the wallet shows it, on either network
 * @param chain - Chain of the table
 * @returns {AddressedPayee} What the address pays to and its network
 * @throws {RangeError} When the chain has no such address
 */
export function readPayee(address: string, chain: BitcoinChainName): AddressedPayee {
  const payee = readAddress(address, chain);
  if (payee !== undefined) return payee;
  throw new RangeError(`This is no ${chain} address a message signature can speak for`);
}

/**
 * Finds the address type under which a recovered signer holds an address.
 * @param signer - What `recover` answered
 * @param address - Address the signer should hold
 * @param chain - Chain of the table
 * @returns {Payee["type"] | undefined} The type that matched, undefined when none does
 * @throws {RangeError} When the chain has no such address
 */
export function matchAddress(
  signer: Readonly<Omit<Signer, "address">>,
  address: string,
  chain: BitcoinChainName,
): Payee["type"] | undefined {
  const payee = readPayee(address, chain);
  const { publicKey, addressType } = signer;
  const recovered = { publicKey: Uint8Array.fromHex(publicKey), addressType };
  return signerHolds(recovered, payee, chain) ? payee.type : undefined;
}

/**
 * Recovers who signed a message: the key the header names and its address.
 * @param message - The signed message
 * @param options - The signature, the chain, and the network to write the address for
 * @returns {Signer} The signer. Any signature recovers some key, so compare it with the expected one
 * @throws {TypeError} When the signature is not 65 bytes of base64 or its header is out of range
 * @throws {RangeError} When `r` and `s` recover no key, or the chain or network is unknown
 */
export function recover(message: Message, options: RecoverOptions): Signer {
  const signature = readSignature(options, RECOVER_USAGE);
  const { network = "mainnet" } = options;
  const chain = readChain(options.chain);
  if (network !== "mainnet" && network !== "testnet") {
    throw new RangeError("Network must be mainnet or testnet");
  }
  const signed = { digest: hash(message, { chain }), chain };
  const { publicKey, addressType } = recoverHeaderSigner(signature, signed);
  const payee = payeeOf(publicKey, { chain, type: addressType });
  return {
    publicKey: publicKey.toHex(),
    address: writeAddress(payee, chain, network),
    addressType,
  };
}

/**
 * Checks a message signature against the address or the public key of its signer.
 * @param message - The signed message
 * @param options - The signature, base64 or `r||s` in hex, and who should have made it
 * @returns {boolean} Whether they did; false for a signature that does not read
 * @throws {TypeError} When the options name no signature or not exactly one signer, or the
 * signature is BIP322's
 * @throws {RangeError} When the address is none a message signature can speak for, or the public key
 * is no SEC1 point
 */
export function verify(message: Message, options: VerifyOptions): boolean {
  assertVerification(options, VERIFY_USAGE);
  refuseBip322(options.signature);
  const chain = readChain(options.chain);
  const digest = hash(message, { chain });
  let signedBy: (signer: HeaderSigner) => boolean;
  if (options.address === undefined) {
    const expected = decodePublicKey(options.publicKey);
    signedBy = (signer) => equalBytes(decodePublicKey(signer.publicKey.toHex()), expected);
  } else {
    const payee = readPayee(options.address, chain);
    if (payee.version !== undefined && payee.type !== "segwit") {
      throw new RangeError(`A ${payee.type} address signs messages by BIP322, not signmessage`);
    }
    signedBy = (signer) => signerHolds(signer, payee, chain);
  }
  const bare = readBare(options.signature);
  if (bare !== undefined) return bareSigners(bare, digest).some((signer) => signedBy(signer));
  try {
    return signedBy(recoverHeaderSigner(options.signature, { digest, chain }));
  } catch {
    return false;
  }
}
