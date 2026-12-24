/* The 20-byte accounts of Ethereum and TRON: one hash of the key, two ways to write it. */

import { base58 } from "@agntn/encodings/base58";
import { keccak256 } from "@agntn/hashes/keccak";
import { concatBytes } from "./bytes.ts";

/** Bytes of an account, the end of the key's hash. */
const ACCOUNT_BYTES = 20;

/** Version byte that makes a TRON address start with `T`. */
const TRON_VERSION = 0x41;

/** Longest TRON address: base58 of 25 bytes. */
const TRON_ADDRESS_LENGTH = 34;

/**
 * The account of a key: the last 20 bytes of Keccak-256 over the point without its 04.
 * @param publicKey - Uncompressed SEC1 bytes
 * @returns {Uint8Array} 20 bytes
 */
export function accountOf(publicKey: Uint8Array): Uint8Array {
  return keccak256(publicKey.subarray(1)).subarray(-ACCOUNT_BYTES);
}

/**
 * Writes an account the way Ethereum does, with the EIP-55 checksum in the letter case.
 * @param account - 20 bytes
 * @returns {string} The 0x address
 */
export function writeEvmAddress(account: Uint8Array): string {
  const digits = account.toHex();
  const checksum = keccak256(new TextEncoder().encode(digits)).toHex();
  const cased = Array.from(digits, (digit, index) =>
    Number.parseInt(checksum[index] ?? "0", 16) >= 8 ? digit.toUpperCase() : digit,
  );
  return `0x${cased.join("")}`;
}

/**
 * Reads an Ethereum address, holding mixed case to its EIP-55 checksum.
 * @param address - The 0x address
 * @returns {Uint8Array} The 20-byte account
 * @throws {RangeError} When it isn't 20 bytes of hex behind 0x, or the checksum misses
 */
export function readEvmAddress(address: string): Uint8Array {
  if (!/^0x[0-9a-f]{40}$/iu.test(address)) {
    throw new RangeError("An Ethereum address is 0x and 40 hex digits");
  }
  const digits = address.slice(2);
  const account = Uint8Array.fromHex(digits);
  const plain = digits === digits.toLowerCase() || digits === digits.toUpperCase();
  if (plain || writeEvmAddress(account) === address) return account;
  throw new RangeError("The letter case of this address breaks its EIP-55 checksum");
}

/**
 * Writes an account the way TRON does.
 * @param account - 20 bytes
 * @returns {string} The `T...` address
 */
export function writeTronAddress(account: Uint8Array): string {
  return base58.encode(concatBytes(Uint8Array.of(TRON_VERSION), account), { check: true });
}

/**
 * Reads a TRON address.
 * @param address - The `T...` address
 * @returns {Uint8Array} The 20-byte account
 * @throws {RangeError} When it isn't base58check of a TRON account
 */
export function readTronAddress(address: string): Uint8Array {
  if (address.length === TRON_ADDRESS_LENGTH) {
    try {
      const body = base58.decode(address, { check: true });
      if (body.length === 1 + ACCOUNT_BYTES && body[0] === TRON_VERSION) return body.subarray(1);
    } catch {
      /** Falls through to the one error every misread address gets. */
    }
  }
  throw new RangeError("A TRON address is base58 that starts with T, checksum included");
}
