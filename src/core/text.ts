/** Whole bytes of hex behind an optional 0x. */
const HEX = /^(?:0x)?((?:[0-9a-f]{2})+)$/iu;

/** Bytes of `r||s` in ECDSA, or of R and S in Ed25519 and sr25519. */
export const SIGNATURE_BYTES = 64;

/**
 * Reads hex as wallets print it, with or without 0x.
 * @param text - Any text
 * @returns {Uint8Array | undefined} The bytes, undefined when it isn't whole bytes of hex
 */
export function readHex(text: string): Uint8Array | undefined {
  const digits = HEX.exec(text)?.[1];
  return digits === undefined ? undefined : Uint8Array.fromHex(digits);
}

/**
 * Reads base64, padded or not.
 * @param text - Any text
 * @returns {Uint8Array | undefined} The bytes, undefined when it isn't base64
 */
export function readBase64(text: string): Uint8Array | undefined {
  try {
    return Uint8Array.fromBase64(text);
  } catch {
    return undefined;
  }
}

/**
 * Reads a bare 64-byte signature, which wallets print as hex or as base64. The two never mix up:
 * 64 bytes are 128 digits of hex and 86 characters of base64.
 * @param signature - Signature text
 * @returns {Uint8Array | undefined} The 64 bytes, undefined for anything else
 */
export function readBareSignature(signature: string): Uint8Array | undefined {
  const bytes = readHex(signature) ?? readBase64(signature);
  return bytes?.length === SIGNATURE_BYTES ? bytes : undefined;
}

/**
 * Refuses text that is no bare 64-byte signature.
 * @param signature - Signature text
 * @throws {TypeError} Unless it is 64 bytes of hex or base64
 */
export function assertBareSignature(signature: string): void {
  if (readBareSignature(signature) !== undefined) return;
  throw new TypeError("Signature must be 64 bytes of hex or base64");
}
