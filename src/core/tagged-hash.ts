import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes } from "./bytes.ts";

/**
 * BIP340 tagged hash: SHA-256 over the tag's SHA-256 twice, then the data.
 * @param tag - Tag text, such as `TapTweak`
 * @param data - Bytes to hash
 * @returns {Uint8Array} 32-byte digest
 */
export function taggedHash(tag: string, data: Uint8Array): Uint8Array {
  const prefix = sha256(new TextEncoder().encode(tag));
  return sha256(concatBytes(prefix, prefix, data));
}
