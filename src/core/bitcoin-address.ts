/*
 * Addresses of the chains that sign messages the way Bitcoin Core does. @agntn/chains reads
 * mainnet addresses only and writes none, so the prefixes live here until it does both.
 */

import { createBase58check, type Base58CheckCodec } from "@agntn/encodings/base58";
import { segwit } from "@agntn/encodings/bech32";
import { blake256 } from "@agntn/hashes/blake256";
import { hash160, ripemd160 } from "@agntn/hashes/ripemd160";
import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes, equalBytes } from "./bytes.ts";
import { decodeCashAddr, encodeCashAddr } from "./cashaddr.ts";

/** Networks whose addresses differ. */
export type Network = "mainnet" | "testnet";

/** What one network writes in front of a hash. */
interface AddressPrefixes {
  /** Base58 version of P2PKH as hex; missing where addresses are CashAddr. */
  readonly p2pkh?: string;
  /** Base58 versions of P2SH as hex, the one wallets write first. Only where SegWit nests there. */
  readonly p2sh?: readonly string[];
  /** Bech32 prefix of SegWit. */
  readonly hrp?: string;
  /** CashAddr prefix, and the address types that pay a key hash. */
  readonly cashaddr?: { readonly prefix: string; readonly keyTypes: readonly number[] };
}

/** One chain with a Core style `signmessage`. */
interface BitcoinChain {
  /** First line of what gets hashed, so a signed message never passes for a transaction. */
  readonly preamble: string;
  readonly mainnet: AddressPrefixes;
  readonly testnet: AddressPrefixes;
}

/**
 * Preambles and prefixes from the source of each node, `chainparams.cpp` for the latter. Dash kept
 * its first name in the preamble, and Bitcoin Cash type 2 is a token aware P2PKH: the same key hash
 * under another letter.
 */
export const BITCOIN_CHAINS = {
  bitcoin: {
    preamble: "Bitcoin Signed Message:\n",
    mainnet: { p2pkh: "00", p2sh: ["05"], hrp: "bc" },
    testnet: { p2pkh: "6f", p2sh: ["c4"], hrp: "tb" },
  },
  bitcoincash: {
    preamble: "Bitcoin Signed Message:\n",
    mainnet: { cashaddr: { prefix: "bitcoincash", keyTypes: [0, 2] } },
    testnet: { cashaddr: { prefix: "bchtest", keyTypes: [0, 2] } },
  },
  bitcoingold: {
    preamble: "Bitcoin Gold Signed Message:\n",
    mainnet: { p2pkh: "26", p2sh: ["17"], hrp: "btg" },
    testnet: { p2pkh: "6f", p2sh: ["c4"], hrp: "tbtg" },
  },
  bitcoinsv: {
    preamble: "Bitcoin Signed Message:\n",
    mainnet: { p2pkh: "00" },
    testnet: { p2pkh: "6f" },
  },
  dash: {
    preamble: "DarkCoin Signed Message:\n",
    mainnet: { p2pkh: "4c" },
    testnet: { p2pkh: "8c" },
  },
  decred: {
    preamble: "Decred Signed Message:\n",
    mainnet: { p2pkh: "073f" },
    testnet: { p2pkh: "0f21" },
  },
  dogecoin: {
    preamble: "Dogecoin Signed Message:\n",
    mainnet: { p2pkh: "1e" },
    testnet: { p2pkh: "71" },
  },
  ecash: {
    preamble: "eCash Signed Message:\n",
    mainnet: { cashaddr: { prefix: "ecash", keyTypes: [0] } },
    testnet: { cashaddr: { prefix: "ectest", keyTypes: [0] } },
  },
  litecoin: {
    preamble: "Litecoin Signed Message:\n",
    mainnet: { p2pkh: "30", p2sh: ["32", "05"], hrp: "ltc" },
    testnet: { p2pkh: "6f", p2sh: ["3a", "c4"], hrp: "tltc" },
  },
  pepecoin: {
    preamble: "Pepecoin Signed Message:\n",
    mainnet: { p2pkh: "38" },
    testnet: { p2pkh: "71" },
  },
  zcash: {
    preamble: "Zcash Signed Message:\n",
    mainnet: { p2pkh: "1cb8" },
    testnet: { p2pkh: "1d25" },
  },
} as const satisfies Readonly<Record<string, BitcoinChain>>;

/** A chain with a Core style `signmessage`. */
export type BitcoinChainName = keyof typeof BITCOIN_CHAINS;

/** Address types one key holds alone: P2PKH, P2SH-P2WPKH and P2WPKH. */
export type KeyAddressType = "legacy" | "p2sh" | "segwit";

/** What an address pays to, `witness` for a SegWit version past Taproot. */
export interface Payee {
  readonly type: KeyAddressType | "p2wsh" | "taproot" | "witness";
  /** Hash or witness program the address commits to. */
  readonly program: Uint8Array;
  /** Witness version, missing outside SegWit. */
  readonly version?: number;
}

/** An address taken apart, and the network it came from. */
export interface AddressedPayee extends Payee {
  readonly network: Network;
}

/**
 * What an address can look like: printable ASCII, and short enough that a wall of text costs
 * nothing. Without the first part the Kelvin sign would pass for a `K` once lowercased.
 */
const ADDRESS_TEXT = /^[!-~]{1,100}$/u;

/** Hex digits of the 20-byte hash behind a base58 version. */
const HASH_DIGITS = 40;

const bitcoinBase58 = /* @__PURE__ */ createBase58check(sha256);
const decredBase58 = /* @__PURE__ */ createBase58check(blake256);

/**
 * Base58Check as a chain sums it: Decred by BLAKE-256, the rest by SHA-256.
 * @param chain - Whose addresses to read or write
 * @returns {Base58CheckCodec} The codec
 */
function base58Of(chain: BitcoinChainName): Base58CheckCodec {
  return chain === "decred" ? decredBase58 : bitcoinBase58;
}

/**
 * Names the output type of a witness program; Taproot is version 1 with 32 bytes only.
 * @param version - Witness version
 * @param length - Program length in bytes
 * @returns {Payee["type"]} segwit, p2wsh, taproot or witness
 */
function witnessType(version: number, length: number): Payee["type"] {
  if (version === 0) return length === 20 ? "segwit" : "p2wsh";
  return version === 1 && length === 32 ? "taproot" : "witness";
}

/**
 * Reads a base58 address: P2PKH, or P2SH where SegWit nests in it.
 * @param address - Candidate address
 * @param chain - Whose checksum it carries
 * @param prefixes - What the network writes in front of a hash
 * @returns {Payee | undefined} The hash, undefined when it isn't from here
 */
function readBase58(
  address: string,
  chain: BitcoinChainName,
  prefixes: AddressPrefixes,
): Payee | undefined {
  let body: string;
  try {
    body = base58Of(chain).decode(address).toHex();
  } catch {
    return undefined;
  }
  const version = body.slice(0, -HASH_DIGITS);
  const program = Uint8Array.fromHex(body.slice(version.length));
  if (version === prefixes.p2pkh) return { type: "legacy", program };
  return prefixes.p2sh?.includes(version) ? { type: "p2sh", program } : undefined;
}

/**
 * Reads a SegWit address of any version by the BIP350 rules, which `segwit.decode` enforces.
 * @param address - Candidate address
 * @param hrp - Bech32 prefix of the network
 * @returns {Payee | undefined} The program, undefined for anything that is not one
 */
function readWitness(address: string, hrp: string): Payee | undefined {
  try {
    const { prefix, version, program } = segwit.decode(address);
    if (prefix !== hrp) return undefined;
    return { type: witnessType(version, program.length), program, version };
  } catch {
    return undefined;
  }
}

/**
 * Reads what an address pays to, on either network, since a signature is the same on both.
 * @param address - Address as the wallet shows it
 * @param chain - Chain it belongs to
 * @returns {AddressedPayee | undefined} Type, hash and network, undefined when no key on the chain
 * could hold it
 */
export function readAddress(address: string, chain: BitcoinChainName): AddressedPayee | undefined {
  if (!ADDRESS_TEXT.test(address)) return undefined;
  for (const network of ["mainnet", "testnet"] as const) {
    const prefixes: AddressPrefixes = BITCOIN_CHAINS[chain][network];
    const { cashaddr, hrp } = prefixes;
    const keyHash = cashaddr && decodeCashAddr(address, cashaddr);
    if (keyHash) return { type: "legacy", program: keyHash, network };
    const payee =
      readBase58(address, chain, prefixes) ?? (hrp ? readWitness(address, hrp) : undefined);
    if (payee) return { ...payee, network };
  }
  return undefined;
}

/**
 * Refuses an uncompressed key where the address can only hash the compressed one.
 * @param addressType - legacy, or any type that takes the compressed key alone
 * @param compressed - Which form the caller asked for
 * @throws {TypeError} For an uncompressed key outside legacy
 */
export function assertKeyForm(addressType: string, compressed: boolean): void {
  if (compressed || addressType === "legacy") return;
  throw new TypeError("Only legacy hashes an uncompressed key; the other types compress it");
}

/** Whose address of a key to work out. */
interface KeyAddress {
  readonly chain: BitcoinChainName;
  readonly type: KeyAddressType;
}

/**
 * What the address of a key pays to.
 * @param publicKey - SEC1 bytes, hashed as they are; compressed for p2sh and segwit
 * @param target - The chain, where Decred hashes by BLAKE-256, and the address type
 * @returns {Payee} The 20 bytes the address commits to
 */
export function payeeOf(publicKey: Uint8Array, target: Readonly<KeyAddress>): Payee {
  const { chain, type } = target;
  if (chain === "decred") return { type, program: ripemd160(blake256(publicKey)) };
  const program = hash160(publicKey);
  if (type === "legacy") return { type, program };
  if (type === "segwit") return { type, program, version: 0 };
  return { type, program: hash160(concatBytes(Uint8Array.of(0, program.length), program)) };
}

/**
 * Whether a public key holds an address, in the exact form the address hashes.
 * @param publicKey - SEC1 bytes, compressed or not
 * @param payee - The address, from `readAddress`
 * @param chain - Chain it belongs to
 * @returns {boolean} False for scripts, and for an uncompressed key against SegWit
 */
export function holdsAddress(
  publicKey: Uint8Array,
  payee: Readonly<Payee>,
  chain: BitcoinChainName,
): boolean {
  const { type, program } = payee;
  if (type !== "legacy" && type !== "p2sh" && type !== "segwit") return false;
  if (type !== "legacy" && publicKey.length !== 33) return false;
  return equalBytes(payeeOf(publicKey, { chain, type }).program, program);
}

/**
 * Writes an address.
 * @param payee - What it pays to
 * @param chain - Chain it belongs to
 * @param network - Network it is for
 * @returns {string} The address
 * @throws {RangeError} When the chain has no such address type
 */
export function writeAddress(
  payee: Readonly<Payee>,
  chain: BitcoinChainName,
  network: Network,
): string {
  const { cashaddr, hrp, p2pkh, p2sh }: AddressPrefixes = BITCOIN_CHAINS[chain][network];
  const { type, program, version } = payee;
  if (hrp !== undefined && version !== undefined) return segwit.encode(hrp, version, program);
  if (type === "legacy" && cashaddr !== undefined) return encodeCashAddr(program, cashaddr.prefix);
  const prefix = type === "p2sh" ? p2sh?.[0] : p2pkh;
  if (prefix === undefined || version !== undefined) {
    throw new RangeError(`${chain} has no ${type} address`);
  }
  return base58Of(chain).encode(concatBytes(Uint8Array.fromHex(prefix), program));
}
