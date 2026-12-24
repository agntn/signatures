import { sha256 } from "@agntn/hashes/sha2";

/**
 * SHA-256 twice, what Bitcoin hashes messages and transactions with. `@agntn/hashes` renamed its own
 * in 0.8, and this works on either side of that release.
 * @param data - Bytes to hash
 * @returns {Uint8Array} 32 bytes
 */
export function hash256(data: Uint8Array): Uint8Array {
  return sha256(sha256(data));
}
