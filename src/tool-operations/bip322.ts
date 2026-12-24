import { writeAddress, type Network } from "../core/bitcoin-address.ts";
import {
  assertSignature,
  readSigner,
  sign,
  verify,
  type BIP322Format,
  type BIP322SigningType,
  type BIP322State,
} from "../core/bip322/index.ts";
import {
  BIP322_ADDRESS_TYPES,
  MAX_ADDRESS_LENGTH,
  MAX_SIGNATURE_LENGTH,
  NETWORKS,
  SECP256K1_PRIVATE_KEY_PATTERN,
} from "../tool-contract.ts";
import {
  boundedString,
  hexArgument,
  optionalChoice,
  optionalFlag,
  requiredString,
} from "./arguments.ts";
import { result, type ToolResult } from "./results.ts";

/** A BIP322 signature and the address it speaks for. */
export interface Bip322SignatureDetails {
  network: Network;
  addressType: BIP322SigningType;
  address: string;
  format: "simple" | "full";
  signature: string;
}

/** The verdict on a BIP322 signature. */
export interface Bip322VerificationDetails {
  state: BIP322State;
  format: BIP322Format;
  addressType: string;
  reason?: string;
  publicKey?: string;
  lockTime?: number;
  sequence?: number;
}

/** Arguments of `signatures_bip322_sign`, raw until the executor checks them. */
export type SignBip322Arguments = Readonly<
  Partial<Record<"message" | "privateKey" | "addressType" | "network" | "compressed", unknown>>
>;

/** Arguments of `signatures_bip322_verify`, raw until the executor checks them. */
export type VerifyBip322Arguments = Readonly<
  Partial<Record<"address" | "message" | "signature", unknown>>
>;

/**
 * Signs a message by BIP322 for the Bitcoin address of a private key.
 * @param args - Message, private key as hex, address type, network and key form
 * @returns {ToolResult<Bip322SignatureDetails>} The signature and the address it proves
 */
export function signBip322(args: SignBip322Arguments): ToolResult<Bip322SignatureDetails> {
  const message = requiredString(args.message, "message");
  const digits = hexArgument(args.privateKey, {
    name: "privateKey",
    pattern: SECP256K1_PRIVATE_KEY_PATTERN,
    shape: "32 bytes",
  });
  const addressType = optionalChoice(args.addressType, {
    name: "addressType",
    allowed: BIP322_ADDRESS_TYPES,
  });
  if (addressType === undefined) {
    throw new TypeError(`addressType must be one of ${BIP322_ADDRESS_TYPES.join(", ")}`);
  }
  const network = optionalChoice(args.network, { name: "network", allowed: NETWORKS }) ?? "mainnet";
  const compressed = optionalFlag(args.compressed, "compressed");
  const options = { privateKey: Uint8Array.fromHex(digits), addressType, compressed };
  const signature = sign(message, options);
  const address = writeAddress(readSigner(options).payee, "bitcoin", network);
  const format = signature.startsWith("ful") ? "full" : "simple";
  return result([`Signature: ${signature}`, `Address: ${address} (${addressType}, ${format})`], {
    network,
    addressType,
    address,
    format,
    signature,
  });
}

/**
 * Verifies a BIP322 signature of a message by a Bitcoin address. Text that is no signature throws,
 * so a cut copy never reads as a verdict.
 * @param args - Address, message and signature
 * @returns {ToolResult<Bip322VerificationDetails>} Valid, invalid or inconclusive, with the reason
 */
export function verifyBip322(args: VerifyBip322Arguments): ToolResult<Bip322VerificationDetails> {
  const address = boundedString(args.address, {
    name: "address",
    maximum: MAX_ADDRESS_LENGTH,
  }).trim();
  const message = requiredString(args.message, "message");
  const signature = boundedString(args.signature, {
    name: "signature",
    maximum: MAX_SIGNATURE_LENGTH,
  }).trim();
  assertSignature(signature, address);
  const verdict = verify(message, { address, signature });
  const { state, format, addressType, reason, publicKey, lockTime = 0, sequence = 0 } = verdict;
  const head = `Signature is ${state} (${format}, ${addressType})`;
  const lines = [reason === undefined ? head : `${head}: ${reason}`];
  if (publicKey !== undefined) lines.push(`Public key: ${publicKey}`);
  if (lockTime > 0 || sequence > 0) {
    lines.push(`Valid from lock time ${lockTime} and sequence ${sequence}`);
  }
  return result(lines, { ...verdict });
}
