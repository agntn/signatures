import { assertKeyForm, payeeOf, type Payee } from "../bitcoin-address.ts";
import { concatBytes } from "../bytes.ts";
import { writeDer } from "../der.ts";
import { publicKeyOf, signDigest } from "../ecdsa.ts";
import type { Message } from "../message.ts";
import { readPrivateKey } from "../options.ts";
import { signSchnorr } from "../schnorr.ts";
import { outputScript, p2pkhScript, toSign, toSpend } from "./challenge.ts";
import { push } from "./script.ts";
import { tweakPrivateKey } from "./taproot.ts";
import {
  SIGHASH_ALL,
  SIGHASH_DEFAULT,
  encodeTransaction,
  encodeWitness,
  legacySighash,
  segwitSighash,
  taprootSighash,
  type Transaction,
} from "./transaction.ts";

/** Address types `sign` writes a signature for. */
export type BIP322SigningType = "legacy" | "p2sh" | "segwit" | "taproot";

/** The key that signs, the address type it signs for and its form. */
export interface BIP322SignOptions {
  /** 32 raw bytes. */
  readonly privateKey: Uint8Array;
  /** legacy, p2sh, segwit or taproot. The key and the type give the address. */
  readonly addressType: BIP322SigningType;
  /** Legacy only: sign for the address of the compressed key. Default: true. */
  readonly compressed?: boolean;
}

/** A key pair and what its address pays to. */
interface Signer {
  readonly privateKey: Uint8Array;
  /** SEC1 bytes, in the form the address hashes. */
  readonly publicKey: Uint8Array;
  readonly payee: Payee;
}

const SIGN_USAGE = "sign(message, { privateKey, addressType })";

const SIGNING_TYPES: readonly string[] = ["legacy", "p2sh", "segwit", "taproot"];

/**
 * Works out the address a signature is for. Taproot comes with its private key tweaked already.
 * @param options - The caller's sign options
 * @returns {Signer} The key pair that signs and what its address pays to
 * @throws {TypeError} When the private key is not bytes, or a type besides legacy gets an
 * uncompressed key
 * @throws {RangeError} When the address type is not one of the four or the key is out of range
 */
export function readSigner(options: Readonly<BIP322SignOptions>): Signer {
  const privateKey = readPrivateKey(options, SIGN_USAGE);
  const { addressType, compressed = true } = options;
  if (!SIGNING_TYPES.includes(addressType)) {
    throw new RangeError(`BIP322 signing takes addressType ${SIGNING_TYPES.join(", ")}`);
  }
  assertKeyForm(addressType, compressed);
  if (addressType === "taproot") {
    const secret = tweakPrivateKey(privateKey);
    const publicKey = publicKeyOf(secret);
    const payee: Payee = { type: "taproot", program: publicKey.subarray(1), version: 1 };
    return { privateKey: secret, publicKey, payee };
  }
  const publicKey = publicKeyOf(privateKey, { compressed });
  const payee = payeeOf(publicKey, { chain: "bitcoin", type: addressType });
  return { privateKey, publicKey, payee };
}

/**
 * Signs a sighash and closes it with the hash type, the way a script takes it.
 * @param digest - Sighash
 * @param privateKey - 32 bytes
 * @returns {Uint8Array} DER with low s, then the `SIGHASH_ALL` byte
 */
function ecdsaSignature(digest: Uint8Array, privateKey: Uint8Array): Uint8Array {
  const { signature } = signDigest(digest, privateKey);
  return concatBytes(writeDer(signature), Uint8Array.of(SIGHASH_ALL));
}

/**
 * Signs a P2PKH spend: the signature and the key go in the scriptSig.
 * @param spend - `to_spend`
 * @param signer - The key pair and its address
 * @returns {Transaction} The signed `to_sign`
 */
function signLegacy(spend: Readonly<Transaction>, signer: Readonly<Signer>): Transaction {
  const digest = legacySighash(toSign(spend), outputScript(signer.payee));
  const signature = ecdsaSignature(digest, signer.privateKey);
  return toSign(spend, { scriptSig: concatBytes(push(signature), push(signer.publicKey)) });
}

/**
 * Signs a P2WPKH spend, native or wrapped in P2SH: the signature and the key go in the witness.
 * @param spend - `to_spend`
 * @param signer - The key pair and its address
 * @returns {Transaction} The signed `to_sign`, its scriptSig empty unless P2SH wraps the program
 */
function signWitness(spend: Readonly<Transaction>, signer: Readonly<Signer>): Transaction {
  const { privateKey, publicKey, payee } = signer;
  const native = payeeOf(publicKey, { chain: "bitcoin", type: "segwit" });
  const scriptSig = payee.type === "p2sh" ? push(outputScript(native)) : new Uint8Array(0);
  const digest = segwitSighash(toSign(spend), p2pkhScript(native.program));
  return toSign(spend, { scriptSig, witness: [ecdsaSignature(digest, privateKey), publicKey] });
}

/**
 * Signs a Taproot spend by its key path.
 * @param spend - `to_spend`
 * @param signer - The tweaked key pair and its address
 * @returns {Transaction} The signed `to_sign`
 */
function signTaproot(spend: Readonly<Transaction>, signer: Readonly<Signer>): Transaction {
  const script = outputScript(signer.payee);
  const digest = taprootSighash(toSign(spend), script, SIGHASH_DEFAULT);
  return toSign(spend, { witness: [signSchnorr(digest, signer.privateKey)] });
}

/**
 * Signs a message by BIP322 for the address of a key: simple (`smp`) for P2WPKH and a Taproot key
 * path, full (`ful`) for P2SH-P2WPKH and P2PKH, the formats BIP322 lets each of them take. The
 * signature is the same on mainnet and testnet, which share scripts.
 * @param message - Text or bytes
 * @param options - Private key, address type, and for legacy whether the key is compressed
 * @returns {string} The signature, prefixed by its format
 * @throws {TypeError} When the private key is not bytes, or a type besides legacy gets an
 * uncompressed key
 * @throws {RangeError} When the address type is not one of those four or the key is out of range
 */
export function sign(message: Message, options: Readonly<BIP322SignOptions>): string {
  const signer = readSigner(options);
  const spend = toSpend(message, outputScript(signer.payee));
  if (signer.payee.type === "legacy") {
    return `ful${encodeTransaction(signLegacy(spend, signer), true).toBase64()}`;
  }
  const signed =
    signer.payee.type === "taproot" ? signTaproot(spend, signer) : signWitness(spend, signer);
  if (signer.payee.type === "p2sh") return `ful${encodeTransaction(signed, true).toBase64()}`;
  return `smp${encodeWitness(signed.inputs[0]?.witness ?? []).toBase64()}`;
}
