/**
 * Writes a length as Bitcoin's CompactSize: one byte below 253, else a marker and little endian.
 * @param value - A length up to 2^32 - 1
 * @returns {Uint8Array} One, three or five bytes
 */
export function compactSize(value: number): Uint8Array<ArrayBuffer> {
  if (value < 0xfd) return Uint8Array.of(value);
  const wide = value > 0xffff;
  const bytes = new Uint8Array(wide ? 5 : 3);
  const view = new DataView(bytes.buffer);
  view.setUint8(0, wide ? 0xfe : 0xfd);
  if (wide) view.setUint32(1, value, true);
  else view.setUint16(1, value, true);
  return bytes;
}

/**
 * Writes a length as unsigned LEB128, seven bits a byte with the low ones first: Sui's BCS vectors
 * and Monero's varints.
 * @param value - The length
 * @returns {Uint8Array} One byte below 128, more above it
 */
export function leb128(value: number): Uint8Array<ArrayBuffer> {
  const bytes: number[] = [];
  let rest = value;
  while (rest >= 0x80) {
    bytes.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  bytes.push(rest);
  return Uint8Array.from(bytes);
}
