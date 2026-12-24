import { readAddress, type Payee } from "../bitcoin-address.ts";
import { concatBytes } from "../bytes.ts";
import { messageBytes, type Message } from "../message.ts";
import { taggedHash } from "../tagged-hash.ts";
import { transactionId, type Transaction } from "./transaction.ts";

/** The script an address pays to, which a BIP322 signature has to spend. */
export interface Challenge {
  readonly type: Payee["type"];
  /** scriptPubKey, the `message_challenge` of `to_spend`. */
  readonly script: Uint8Array;
  /** Hash or witness program the script commits to. */
  readonly program: Uint8Array;
}

const OP_0 = 0x00;
const OP_1 = 0x51;
const OP_RETURN = 0x6a;
const OP_DUP = 0x76;
const OP_EQUAL = 0x87;
const OP_EQUALVERIFY = 0x88;
const OP_HASH160 = 0xa9;
const OP_CHECKSIG = 0xac;

/**
 * P2PKH script, also the script code a P2WPKH input signs.
 * @param hash - HASH160 of the public key
 * @returns {Uint8Array} `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY OP_CHECKSIG`
 */
export function p2pkhScript(hash: Uint8Array): Uint8Array {
  return concatBytes(
    Uint8Array.of(OP_DUP, OP_HASH160, hash.length),
    hash,
    Uint8Array.of(OP_EQUALVERIFY, OP_CHECKSIG),
  );
}

/**
 * The scriptPubKey of an address.
 * @param payee - The address taken apart
 * @returns {Uint8Array} Its script
 */
export function outputScript(payee: Readonly<Payee>): Uint8Array {
  const { type, program, version } = payee;
  if (type === "legacy") return p2pkhScript(program);
  if (type === "p2sh") {
    const head = Uint8Array.of(OP_HASH160, program.length);
    return concatBytes(head, program, Uint8Array.of(OP_EQUAL));
  }
  const opcode = version ? OP_1 + version - 1 : OP_0;
  return concatBytes(Uint8Array.of(opcode, program.length), program);
}

/**
 * Reads the script a Bitcoin address pays to. Mainnet and testnet share scripts, so a signature
 * holds for the same key on both.
 * @param address - Bitcoin address
 * @returns {Challenge} Its type, script and program
 * @throws {RangeError} When the text is no Bitcoin address
 */
export function challengeOf(address: string): Challenge {
  const payee = readAddress(address, "bitcoin");
  if (payee === undefined) throw new RangeError("This is no valid Bitcoin address");
  return { type: payee.type, script: outputScript(payee), program: payee.program };
}

/**
 * The virtual `to_spend`: an input pushing the tagged hash of the message, an output paying the
 * address.
 * @param message - Signed message
 * @param script - scriptPubKey of the address
 * @returns {Transaction} `to_spend`
 */
export function toSpend(message: Message, script: Uint8Array): Transaction {
  const hash = taggedHash("BIP0322-signed-message", messageBytes(message));
  const scriptSig = concatBytes(Uint8Array.of(OP_0, 32), hash);
  return {
    version: 0,
    inputs: [{ txid: new Uint8Array(32), vout: 0xffffffff, scriptSig, sequence: 0, witness: [] }],
    outputs: [{ value: 0n, script }],
    lockTime: 0,
  };
}

/** What a signature puts on `to_sign`; a simple one leaves the scriptSig empty. */
export interface ToSignFields {
  readonly scriptSig?: Uint8Array;
  readonly witness?: readonly Uint8Array[];
}

/** The one output every `to_sign` has: nothing paid to `OP_RETURN`. */
export const TO_SIGN_OUTPUT = { value: 0n, script: Uint8Array.of(OP_RETURN) } as const;

/**
 * The virtual `to_sign` transaction, spending output 0 of `to_spend`.
 * @param spend - `to_spend`
 * @param fields - scriptSig and witness of the signature
 * @returns {Transaction} `to_sign`
 */
export function toSign(
  spend: Readonly<Transaction>,
  fields: Readonly<ToSignFields> = {},
): Transaction {
  const { scriptSig = new Uint8Array(0), witness = [] } = fields;
  return {
    version: 0,
    inputs: [{ txid: transactionId(spend), vout: 0, scriptSig, sequence: 0, witness }],
    outputs: [TO_SIGN_OUTPUT],
    lockTime: 0,
  };
}
