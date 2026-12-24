/*
 * The virtual transactions BIP322 signs over: one input that spends a zero output, signed whole.
 * Anything else a Bitcoin transaction can be is the business of @agntn/transactions, which takes
 * over from here once it is on npm.
 */

import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes, joinBytes } from "../bytes.ts";
import { hash256 } from "../hash256.ts";
import { compactSize } from "../lengths.ts";
import { taggedHash } from "../tagged-hash.ts";

/** One transaction input; `txid` keeps the byte order of the hash, not the reversed hex. */
export interface TransactionInput {
  readonly txid: Uint8Array;
  readonly vout: number;
  readonly scriptSig: Uint8Array;
  readonly sequence: number;
  readonly witness: readonly Uint8Array[];
}

/** One transaction output, its value in satoshis. */
export interface TransactionOutput {
  readonly value: bigint;
  readonly script: Uint8Array;
}

/** A Bitcoin transaction as the network serializes it. */
export interface Transaction {
  readonly version: number;
  readonly inputs: readonly TransactionInput[];
  readonly outputs: readonly TransactionOutput[];
  readonly lockTime: number;
}

/** The hash type a 64-byte Taproot signature implies, committing like `SIGHASH_ALL`. */
export const SIGHASH_DEFAULT = 0x00;

/** Signs every input and output; the one type BIP322 takes from an ECDSA signature. */
export const SIGHASH_ALL = 0x01;

/**
 * Writes a number as 4 bytes, little endian.
 * @param value - Unsigned 32-bit integer
 * @returns {Uint8Array} The 4 bytes
 */
function uint32(value: number): Uint8Array {
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

/**
 * Prefixes bytes with their length as a CompactSize.
 * @param bytes - Bytes to frame
 * @returns {Uint8Array} Length, then the bytes
 */
export function varBytes(bytes: Uint8Array): Uint8Array {
  return concatBytes(compactSize(bytes.length), bytes);
}

/**
 * Serializes an outpoint: the txid bytes, then the output index.
 * @param input - Input whose outpoint to write
 * @returns {Uint8Array} 36 bytes
 */
function outpoint(input: Readonly<TransactionInput>): Uint8Array {
  return concatBytes(input.txid, uint32(input.vout));
}

/**
 * Serializes outputs: value, then the script with its length.
 * @param outputs - Outputs to write
 * @returns {Uint8Array} The bytes of all of them in order
 */
function serializeOutputs(outputs: readonly TransactionOutput[]): Uint8Array {
  return joinBytes(
    outputs.flatMap((output) => {
      const value = new Uint8Array(8);
      new DataView(value.buffer).setBigUint64(0, output.value, true);
      return [value, varBytes(output.script)];
    }),
  );
}

/**
 * Serializes a witness stack: the item count, then each item with its length.
 * @param stack - Witness items
 * @returns {Uint8Array} The stack bytes, the body of a simple signature
 */
export function encodeWitness(stack: readonly Uint8Array[]): Uint8Array {
  return joinBytes([compactSize(stack.length), ...stack.map((item) => varBytes(item))]);
}

/**
 * Serializes a transaction, with the BIP144 marker and witnesses when asked and any input has one.
 * @param transaction - Transaction to write
 * @param withWitness - Whether to write witnesses; the txid leaves them out
 * @returns {Uint8Array} The transaction bytes
 */
export function encodeTransaction(
  transaction: Readonly<Transaction>,
  withWitness: boolean,
): Uint8Array {
  const { version, inputs, outputs, lockTime } = transaction;
  const segwit = withWitness && inputs.some((input) => input.witness.length > 0);
  return joinBytes([
    uint32(version),
    segwit ? Uint8Array.of(0, 1) : new Uint8Array(0),
    compactSize(inputs.length),
    ...inputs.flatMap((input) => [
      outpoint(input),
      varBytes(input.scriptSig),
      uint32(input.sequence),
    ]),
    compactSize(outputs.length),
    serializeOutputs(outputs),
    ...(segwit ? inputs.map((input) => encodeWitness(input.witness)) : []),
    uint32(lockTime),
  ]);
}

/**
 * Hashes a transaction without its witnesses, the txid in the byte order an outpoint holds.
 * @param transaction - Transaction to hash
 * @returns {Uint8Array} 32 bytes, reversed against the hex an explorer prints
 */
export function transactionId(transaction: Readonly<Transaction>): Uint8Array {
  return hash256(encodeTransaction(transaction, false));
}

/** Reads consensus encoded bytes front to back, refusing a short read. */
class ByteReader {
  readonly #bytes: Uint8Array;
  #offset = 0;

  constructor(bytes: Uint8Array) {
    this.#bytes = bytes;
  }

  /**
   * Refuses bytes left over at the end.
   * @throws {RangeError} When any are
   */
  finish(): void {
    if (this.#offset < this.#bytes.length) throw new RangeError("has bytes past its end");
  }

  /**
   * Reads the next bytes.
   * @param length - How many
   * @returns {Uint8Array} A copy of them
   */
  read(length: number): Uint8Array {
    const end = this.#offset + length;
    if (end > this.#bytes.length) throw new RangeError("ends early");
    const bytes = this.#bytes.slice(this.#offset, end);
    this.#offset = end;
    return bytes;
  }

  /**
   * Reads 4 bytes, little endian.
   * @returns {number} The unsigned integer
   */
  uint32(): number {
    return new DataView(this.read(4).buffer).getUint32(0, true);
  }

  /**
   * Reads a CompactSize, refusing a longer form than the value needs, as Core does.
   * @returns {number} The value
   */
  compactSize(): number {
    const [first = 0] = this.read(1);
    if (first < 0xfd) return first;
    const width = 2 ** (first - 0xfc);
    let value = 0;
    for (const byte of this.read(width).toReversed()) value = value * 256 + byte;
    const floor = first === 0xfd ? 0xfd : 2 ** (4 * width);
    if (value < floor) throw new RangeError("holds a non-canonical length");
    return value;
  }

  /**
   * Reads a list behind its CompactSize count.
   * @param item - Reads one item
   * @returns {T[]} The items in order
   */
  list<T>(item: () => T): T[] {
    const count = this.compactSize();
    const items: T[] = [];
    for (let index = 0; index < count; index++) items.push(item());
    return items;
  }

  /**
   * Reads bytes framed by their CompactSize length.
   * @returns {Uint8Array} The bytes
   */
  varBytes(): Uint8Array {
    return this.read(this.compactSize());
  }

  /**
   * Reads a witness stack.
   * @returns {Uint8Array[]} The items
   */
  witness(): Uint8Array[] {
    return this.list(() => this.varBytes());
  }

  /**
   * Reads the witness of every input, refusing the marker over witnesses that are all empty.
   * @param inputs - Inputs in order
   * @returns {TransactionInput[]} The inputs with their witnesses
   */
  witnesses(inputs: readonly TransactionInput[]): TransactionInput[] {
    const witnessed = inputs.map((input) => ({ ...input, witness: this.witness() }));
    if (witnessed.some((input) => input.witness.length > 0)) return witnessed;
    throw new RangeError("has a witness marker without witnesses");
  }

  /**
   * Reads the BIP144 marker and flag when they follow the version.
   * @returns {boolean} Whether the transaction carries witnesses
   */
  segwitMarker(): boolean {
    if (this.#bytes[this.#offset] !== 0) return false;
    const [, flag] = this.read(2);
    if (flag !== 1) throw new RangeError("has an unknown witness flag");
    return true;
  }
}

/**
 * Reads a consensus serialized transaction, with or without BIP144 witnesses.
 * @param bytes - The transaction bytes
 * @returns {Transaction} The transaction
 * @throws {RangeError} When the bytes end early, run past it or break the encoding; the message
 * leaves the subject to the caller
 */
export function decodeTransaction(bytes: Uint8Array): Transaction {
  const reader = new ByteReader(bytes);
  const version = reader.uint32();
  const segwit = reader.segwitMarker();
  const inputs = reader.list<TransactionInput>(() => ({
    txid: reader.read(32),
    vout: reader.uint32(),
    scriptSig: reader.varBytes(),
    sequence: reader.uint32(),
    witness: [],
  }));
  if (inputs.length === 0) throw new RangeError("has no inputs");
  const outputs = reader.list<TransactionOutput>(() => ({
    value: new DataView(reader.read(8).buffer).getBigUint64(0, true),
    script: reader.varBytes(),
  }));
  const witnessed = segwit ? reader.witnesses(inputs) : inputs;
  const lockTime = reader.uint32();
  reader.finish();
  return { version, inputs: witnessed, outputs, lockTime };
}

/**
 * Reads a serialized witness stack, the body of a simple signature.
 * @param bytes - The stack bytes
 * @returns {Uint8Array[]} The items
 * @throws {RangeError} When the bytes end early or run past the stack
 */
export function decodeWitness(bytes: Uint8Array): Uint8Array[] {
  const reader = new ByteReader(bytes);
  const stack = reader.witness();
  reader.finish();
  return stack;
}

/**
 * Legacy sighash of the first input.
 * @param transaction - `to_sign`
 * @param scriptCode - Script of the output it spends
 * @returns {Uint8Array} The digest ECDSA signs under `SIGHASH_ALL`
 */
export function legacySighash(
  transaction: Readonly<Transaction>,
  scriptCode: Uint8Array,
): Uint8Array {
  const inputs = transaction.inputs.map((input, index) => ({
    ...input,
    scriptSig: index === 0 ? scriptCode : new Uint8Array(0),
  }));
  const unsigned = encodeTransaction({ ...transaction, inputs }, false);
  return hash256(concatBytes(unsigned, uint32(SIGHASH_ALL)));
}

/**
 * The outpoints and the sequences of every input, which BIP143 and BIP341 both commit to.
 * @param transaction - `to_sign`
 * @returns {[Uint8Array, Uint8Array]} Outpoints joined, then sequences joined
 */
function signedInputs(transaction: Readonly<Transaction>): [Uint8Array, Uint8Array] {
  const { inputs } = transaction;
  return [
    joinBytes(inputs.map((input) => outpoint(input))),
    joinBytes(inputs.map((input) => uint32(input.sequence))),
  ];
}

/**
 * BIP143 sighash of the first input, which spends the zero output of `to_spend`.
 * @param transaction - `to_sign`
 * @param scriptCode - The P2PKH script of the key hash
 * @returns {Uint8Array} The digest ECDSA signs under `SIGHASH_ALL`
 */
export function segwitSighash(
  transaction: Readonly<Transaction>,
  scriptCode: Uint8Array,
): Uint8Array {
  const [outpoints, sequences] = signedInputs(transaction);
  return hash256(
    concatBytes(
      uint32(transaction.version),
      hash256(outpoints),
      hash256(sequences),
      outpoints.subarray(0, 36),
      varBytes(scriptCode),
      new Uint8Array(8),
      sequences.subarray(0, 4),
      hash256(serializeOutputs(transaction.outputs)),
      uint32(transaction.lockTime),
      uint32(SIGHASH_ALL),
    ),
  );
}

/**
 * BIP341 sighash of the one input, a key path spend of the zero output of `to_spend`.
 * @param transaction - `to_sign` with a single input
 * @param script - Script of the output it spends
 * @param hashType - `SIGHASH_DEFAULT` or `SIGHASH_ALL`, which commit to the same fields
 * @returns {Uint8Array} The digest Schnorr signs
 */
export function taprootSighash(
  transaction: Readonly<Transaction>,
  script: Uint8Array,
  hashType: number,
): Uint8Array {
  const [outpoints, sequences] = signedInputs(transaction);
  return taggedHash(
    "TapSighash",
    concatBytes(
      Uint8Array.of(0, hashType),
      uint32(transaction.version),
      uint32(transaction.lockTime),
      sha256(outpoints),
      sha256(new Uint8Array(8)),
      sha256(varBytes(script)),
      sha256(sequences),
      sha256(serializeOutputs(transaction.outputs)),
      Uint8Array.of(0),
      uint32(0),
    ),
  );
}
