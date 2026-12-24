import { recoverKnownNonce, recoverReusedNonce } from "../core/nonce.ts";
import {
  NONCE_KEY_PATTERN,
  NONCE_SIGNATURE_TYPES,
  SCALAR_PATTERN,
  SEC1_KEY_PATTERN,
} from "../tool-contract.ts";
import { closedObject, hexArgument, isUnset, optionalChoice } from "./arguments.ts";
import { result, type ToolResult } from "./results.ts";

/** What the reused nonce tool answers; the private key stays in the library. */
export interface ReusedNonceDetails {
  type: (typeof NONCE_SIGNATURE_TYPES)[number];
  publicKey: string;
}

/** One key a known nonce gives, without its private half. */
export interface KnownNonceCandidate {
  publicKey: string;
  /** Whether the nonce signed n - s, as when a wallet lowered s afterwards. */
  flipped: boolean;
}

/** What the known nonce tool answers; the private keys stay in the library. */
export interface KnownNonceDetails {
  candidates: KnownNonceCandidate[];
  /** Whether a public key was given and one candidate has it. */
  matched: boolean;
}

/** Arguments of `signatures_secp256k1_nonce_recover`, raw until the executor checks them. */
export type ReusedNonceArguments = Readonly<
  Partial<Record<"type" | "signatures" | "publicKey", unknown>>
>;

/** Arguments of `signatures_secp256k1_known_nonce_recover`, raw until the executor checks them. */
export type KnownNonceArguments = Readonly<
  Partial<Record<"signature" | "nonce" | "publicKey", unknown>>
>;

/**
 * Reads r, s, z or a nonce.
 * @param value - Raw argument
 * @param name - Its name for the error
 * @returns {string} Up to 64 digits
 */
function readScalar(value: unknown, name: string): string {
  return hexArgument(value, { name, pattern: SCALAR_PATTERN, shape: "1 to 64 digits" });
}

/**
 * Reads one signature.
 * @param value - Raw argument
 * @param name - Its name for the error
 * @returns {{ r: string; s: string; z: string }} Its hex parts
 */
function readNonceSignature(value: unknown, name: string): { r: string; s: string; z: string } {
  const { r, s, z } = closedObject(value, { name, keys: ["r", "s", "z"] });
  return {
    r: readScalar(r, `${name}.r`),
    s: readScalar(s, `${name}.s`),
    z: readScalar(z, `${name}.z`),
  };
}

/**
 * Reads the key the result has to match.
 * @param value - Raw argument
 * @param accepted - The pattern, SEC1 or x-only too, and what the error calls it
 * @returns {{ publicKey?: string }} The option, empty when left out
 */
function readExpectedKey(
  value: unknown,
  accepted: { readonly pattern: string; readonly shape: string },
): { publicKey?: string } {
  if (isUnset(value)) return {};
  return { publicKey: hexArgument(value, { name: "publicKey", ...accepted }) };
}

/**
 * Recovers the key behind two signatures that share a nonce and answers with its public key only.
 * @param args - Two signatures with r, s and z, their type and the key the result must match
 * @returns {ToolResult<ReusedNonceDetails>} The public key both signatures verify under
 */
export function recoverReusedNonceKey(args: ReusedNonceArguments): ToolResult<ReusedNonceDetails> {
  const type =
    optionalChoice(args.type, { name: "type", allowed: NONCE_SIGNATURE_TYPES }) ?? "ecdsa";
  const { signatures } = args;
  if (!Array.isArray(signatures) || signatures.length !== 2) {
    throw new TypeError("signatures must be an array of 2 items");
  }
  const first = readNonceSignature(signatures[0], "signatures[0]");
  const second = readNonceSignature(signatures[1], "signatures[1]");
  const expected = readExpectedKey(args.publicKey, {
    pattern: NONCE_KEY_PATTERN,
    shape: "a SEC1 or x-only public key",
  });
  const { publicKey } = recoverReusedNonce(
    [
      { type, ...first },
      { type, ...second },
    ],
    expected,
  );
  const match = expected.publicKey === undefined ? "" : ", and it matches publicKey";
  return result(
    [
      `Recovered the private key of ${publicKey}: both signatures verify under it${match}.`,
      "The key stays out of this answer; recoverReusedNonce from @agntn/signatures/secp256k1 returns it with the nonce.",
    ],
    { type, publicKey },
  );
}

/**
 * Recovers the key behind one ECDSA signature with a known nonce and answers with public keys only.
 * @param args - One signature with r, s and z, the nonce and the key the result must match
 * @returns {ToolResult<KnownNonceDetails>} The key or the two candidates, public halves only
 */
export function recoverKnownNonceKey(args: KnownNonceArguments): ToolResult<KnownNonceDetails> {
  const signature = readNonceSignature(args.signature, "signature");
  const nonce = readScalar(args.nonce, "nonce");
  const expected = readExpectedKey(args.publicKey, {
    pattern: SEC1_KEY_PATTERN,
    shape: "a SEC1 public key",
  });
  const keys = recoverKnownNonce(signature, { nonce, ...expected });
  const candidates = keys.map(({ publicKey, flipped }) => ({ publicKey, flipped }));
  const matched = expected.publicKey !== undefined;
  const facts = candidates.map(({ publicKey, flipped }) => {
    const reading = flipped
      ? "the nonce signed n - s and s was flipped afterwards"
      : "the nonce signed s as given";
    return matched
      ? `Recovered the private key of ${publicKey}, which matches publicKey: ${reading}.`
      : `${publicKey} if ${reading}`;
  });
  const lines = matched
    ? facts
    : [
        "The nonce gives r. The signature verifies under:",
        ...facts,
        "Pass publicKey to settle which one signed.",
      ];
  return result(
    [
      ...lines,
      "The key stays out of this answer; recoverKnownNonce from @agntn/signatures/secp256k1 returns it.",
    ],
    { candidates, matched },
  );
}
