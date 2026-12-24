import {
  addPoints,
  addScalars,
  multiplyGenerator,
  secp256k1,
  subtractScalars,
} from "@agntn/curves/secp256k1";
import { bytesToNumberBE, concatBytes, equalBytes } from "../bytes.ts";
import { publicKeyOf } from "../ecdsa.ts";
import { taggedHash } from "../tagged-hash.ts";
import { varBytes } from "./transaction.ts";

/** First byte BIP341 reserves for an annex, the last of two or more witness items. */
const ANNEX_TAG = 0x50;

/** Control block sizes: parity and leaf version byte, internal key, then up to 128 path nodes. */
const CONTROL = { base: 33, node: 32, nodes: 128 } as const;

/**
 * Drops the annex from a Taproot witness, which no signature check reads here.
 * @param witness - Witness items of the input
 * @returns {readonly Uint8Array[]} The items without the annex
 */
export function withoutAnnex(witness: readonly Uint8Array[]): readonly Uint8Array[] {
  const last = witness.at(-1);
  return witness.length >= 2 && last?.[0] === ANNEX_TAG ? witness.slice(0, -1) : witness;
}

/**
 * Hashes two nodes into their BIP341 branch, the smaller one first.
 * @param left - One node
 * @param right - The other node
 * @returns {Uint8Array} The `TapBranch` hash
 */
function tapBranch(left: Uint8Array, right: Uint8Array): Uint8Array {
  /** Hex of equal length sorts the way the bytes do. */
  const pair = left.toHex() <= right.toHex() ? [left, right] : [right, left];
  return taggedHash("TapBranch", concatBytes(...pair));
}

/**
 * Walks from the leaf hash up the control block path to the Merkle root.
 * @param control - Control block
 * @param leaf - `TapLeaf` hash of the script
 * @returns {Uint8Array} The root
 */
function merkleRoot(control: Uint8Array, leaf: Uint8Array): Uint8Array {
  let node = leaf;
  for (let offset = CONTROL.base; offset < control.length; offset += CONTROL.node) {
    node = tapBranch(node, control.subarray(offset, offset + CONTROL.node));
  }
  return node;
}

/**
 * Tells a control block of the length BIP341 allows.
 * @param control - Last witness item
 * @returns {boolean} True for 33 bytes plus whole path nodes, at most 128 of them
 */
function hasControlLength(control: Uint8Array): boolean {
  const path = control.length - CONTROL.base;
  return path >= 0 && path % CONTROL.node === 0 && path / CONTROL.node <= CONTROL.nodes;
}

/**
 * Tweaks the internal key by the root into the output key.
 * @param internal - x-only internal key
 * @param root - Merkle root of the script tree, empty for a key path only output
 * @returns {Uint8Array | undefined} The compressed output key, undefined when the tweak breaks
 */
export function tweakedKey(internal: Uint8Array, root: Uint8Array): Uint8Array | undefined {
  const tweak = bytesToNumberBE(taggedHash("TapTweak", concatBytes(internal, root)));
  if (tweak >= secp256k1.n) return undefined;
  try {
    return Uint8Array.fromHex(addPoints(`02${internal.toHex()}`, multiplyGenerator(tweak)));
  } catch {
    return undefined;
  }
}

/**
 * Tweaks a private key by BIP341 for a key path spend with no script tree.
 * @param privateKey - 32 bytes
 * @returns {Uint8Array} The key behind the Taproot output key
 */
export function tweakPrivateKey(privateKey: Uint8Array): Uint8Array {
  const point = publicKeyOf(privateKey);
  const secret = point[0] === 2 ? privateKey.toHex() : subtractScalars(0n, privateKey.toHex());
  const tweak = taggedHash("TapTweak", point.subarray(1)).toHex();
  return Uint8Array.fromHex(addScalars(secret, tweak));
}

/**
 * Checks that a script path spend commits to the output key, the part BIP341 settles without
 * running the script.
 * @param stack - Witness items without the annex: inputs, then the script and the control block
 * @param outputKey - x-only output key the address holds
 * @returns {string | undefined} Why the spend cannot be valid, undefined when the commitment holds
 */
export function scriptPathMismatch(
  stack: readonly Uint8Array[],
  outputKey: Uint8Array,
): string | undefined {
  const control = stack.at(-1);
  const script = stack.at(-2);
  if (control === undefined || script === undefined) {
    return "Taproot script path needs a script and a control block";
  }
  if (!hasControlLength(control)) return "Control block has a length BIP341 does not allow";
  const head = control[0] ?? 0;
  const leaf = taggedHash("TapLeaf", concatBytes(Uint8Array.of(head & 0xfe), varBytes(script)));
  const output = tweakedKey(control.subarray(1, CONTROL.base), merkleRoot(control, leaf));
  if (output === undefined) return "Control block holds no valid internal key";
  const parity = (output[0] ?? 0) & 1;
  if (!equalBytes(output.subarray(1), outputKey) || parity !== (head & 1)) {
    return "Control block does not commit to the address";
  }
  return undefined;
}
