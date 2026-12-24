import { fromWordsUnsafe, toWords } from "@agntn/encodings/bech32";

const ALPHABET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS = [0x98f2bc8e61n, 0x79b76d99e2n, 0xf33e5fb3c4n, 0xae2eabe2a8n, 0x1e4f43e470n];

/** Bytes of the hash a key address carries; the format goes up to 64 for scripts. */
const KEY_HASH_BYTES = 20;

/** Characters of a key address behind its prefix: version and hash, then eight of checksum. */
const PAYLOAD_LENGTH = 42;

/** Characters of the checksum. */
const CHECKSUM_LENGTH = 8;

/**
 * The CashAddr polymod, on BigInt because its 40-bit residue outgrows number's bitwise operators.
 * @param prefix - Lowercase prefix the checksum is taken under
 * @param digits - Payload digits, with the checksum or with eight zero digits in its place
 * @returns {bigint} Zero when the checksum holds
 */
function polymod(prefix: string, digits: readonly number[]): bigint {
  const prefixDigits = Array.from(prefix, (character) => (character.codePointAt(0) ?? 0) & 31);
  let checksum = 1n;
  for (const value of [...prefixDigits, 0, ...digits]) {
    const top = checksum >> 35n;
    checksum = ((checksum & 0x07ffffffffn) << 5n) ^ BigInt(value);
    for (const [bit, generator] of GENERATORS.entries()) {
      if ((top >> BigInt(bit)) & 1n) checksum ^= generator;
    }
  }
  return checksum ^ 1n;
}

/**
 * Writes a key hash as CashAddr, prefix included.
 * @param hash - The 20-byte hash the address pays to
 * @param prefix - Lowercase network prefix, such as `bitcoincash` or `ecash`
 * @returns {string} The address, such as `bitcoincash:qz3yjg59ypg6jqpwhaxgvjj44jm4hdx0w5wsxw2qez`
 */
export function encodeCashAddr(hash: Uint8Array, prefix: string): string {
  /** Type 0, pay to pubkey hash, and size code 0 for 20 bytes make a zero version byte. */
  const payload = toWords(Uint8Array.of(0, ...hash));
  const checksum = polymod(prefix, [...payload, ...new Uint8Array(CHECKSUM_LENGTH)]);
  const checksumDigits = Array.from({ length: CHECKSUM_LENGTH }, (_, index) =>
    Number((checksum >> BigInt(5 * (CHECKSUM_LENGTH - 1 - index))) & 31n),
  );
  const text = Array.from([...payload, ...checksumDigits], (digit) => ALPHABET[digit]).join("");
  return `${prefix}:${text}`;
}

/**
 * Payload digits behind an optional prefix, case judged over the whole string as the spec does.
 * @param address - Candidate address
 * @param prefix - Lowercase network prefix the address may carry
 * @returns {number[] | undefined} Payload digits including the checksum, or undefined
 */
function payloadDigits(address: string, prefix: string): number[] | undefined {
  const lower = address.toLowerCase();
  if (address !== lower && address !== address.toUpperCase()) return undefined;
  const payload = lower.startsWith(`${prefix}:`) ? lower.slice(prefix.length + 1) : lower;
  if (payload.length !== PAYLOAD_LENGTH) return undefined;
  const digits = Array.from(payload, (character) => ALPHABET.indexOf(character));
  return digits.includes(-1) ? undefined : digits;
}

/**
 * Reads the key hash out of a CashAddr under one prefix, written or not.
 * @param address - Candidate address
 * @param network - The prefix the checksum is taken under, and the address types that pay a key
 * @returns {Uint8Array | undefined} 20 bytes, undefined for a script address or anything malformed
 */
export function decodeCashAddr(
  address: string,
  network: { readonly prefix: string; readonly keyTypes: readonly number[] },
): Uint8Array | undefined {
  const digits = payloadDigits(address, network.prefix);
  if (digits === undefined || polymod(network.prefix, digits) !== 0n) return undefined;
  const bytes = fromWordsUnsafe(digits.slice(0, -CHECKSUM_LENGTH));
  const version = bytes?.[0] ?? 0xff;
  if (bytes?.length !== 1 + KEY_HASH_BYTES || (version & 0x07) !== 0) return undefined;
  return network.keyTypes.includes(version >> 3) ? bytes.subarray(1) : undefined;
}
