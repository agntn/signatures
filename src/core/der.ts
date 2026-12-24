import { concatBytes } from "./bytes.ts";

/** DER tags BIP66 allows: one sequence of two integers. */
const DER_SEQUENCE = 0x30;
const DER_INTEGER = 0x02;

/**
 * Drops the sign byte, refusing empty, negative and needlessly padded integers.
 * @param value - Content bytes of one DER integer
 * @returns {Uint8Array | undefined} At most 32 unsigned bytes
 */
function unsignedDigits(value: Uint8Array): Uint8Array | undefined {
  const [first, second = 0] = value;
  if (first === undefined || first >= 0x80) return undefined;
  if (first === 0 && value.length > 1 && second < 0x80) return undefined;
  const digits = value.subarray(first === 0 ? 1 : 0);
  return digits.length > 32 ? undefined : digits;
}

/**
 * Reads one DER integer with a short length.
 * @param der - DER signature
 * @param offset - Where its tag sits
 * @returns {[Uint8Array, number] | undefined} 32 bytes and the offset after it
 */
function readInteger(der: Uint8Array, offset: number): [Uint8Array, number] | undefined {
  const length = der[offset + 1] ?? 0;
  const start = offset + 2;
  const value = der.subarray(start, start + length);
  if (der[offset] !== DER_INTEGER || value.length !== length) return undefined;
  const digits = unsignedDigits(value);
  if (digits === undefined) return undefined;
  const padded = new Uint8Array(32);
  padded.set(digits, 32 - digits.length);
  return [padded, start + length];
}

/**
 * Reads r and s from DER as strict as BIP66, no byte to spare.
 * @param der - DER signature without a hash type
 * @returns {Uint8Array | undefined} r then s, undefined for anything looser
 */
export function readStrictDer(der: Uint8Array): Uint8Array | undefined {
  if (der[0] !== DER_SEQUENCE || der[1] !== der.length - 2) return undefined;
  const r = readInteger(der, 2);
  const s = r === undefined ? undefined : readInteger(der, r[1]);
  if (r === undefined || s === undefined || s[1] !== der.length) return undefined;
  return concatBytes(r[0], s[0]);
}

/**
 * Writes one DER integer, shortest form, zero padded only when the top bit is set.
 * @param value - Unsigned bytes, not all zero
 * @returns {Uint8Array} Tag, length and content
 */
function writeInteger(value: Uint8Array): Uint8Array {
  const digits = value.subarray(value.findIndex((byte) => byte !== 0));
  const padding = new Uint8Array((digits[0] ?? 0) >= 0x80 ? 1 : 0);
  return concatBytes(Uint8Array.of(DER_INTEGER, padding.length + digits.length), padding, digits);
}

/**
 * Writes r and s as DER, the form `readStrictDer` takes back.
 * @param signature - 64 bytes, r then s
 * @returns {Uint8Array} DER without a hash type
 */
export function writeDer(signature: Uint8Array): Uint8Array {
  const r = writeInteger(signature.subarray(0, 32));
  const s = writeInteger(signature.subarray(32));
  return concatBytes(Uint8Array.of(DER_SEQUENCE, r.length + s.length), r, s);
}
