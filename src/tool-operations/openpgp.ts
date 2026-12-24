import {
  inspect,
  verify,
  type OpenPGPKey,
  type OpenPGPKeyInspection,
  type OpenPGPMessageInspection,
  type OpenPGPVerification,
} from "../core/openpgp/index.ts";
import { MAX_OPENPGP_LENGTH } from "../tool-contract.ts";
import { boundedString, optionalString } from "./arguments.ts";
import { result, type ToolResult } from "./results.ts";

/** A key block or a signed message, the signed text renamed so AI SDK keeps its own `text`. */
export type OpenpgpInspectionDetails =
  | OpenPGPKeyInspection
  | (Omit<OpenPGPMessageInspection, "text"> & { signedText: string });

/** The verdict, the signed text renamed for the same reason. */
export type OpenpgpVerificationDetails = Omit<OpenPGPVerification, "text"> & { signedText: string };

/** Arguments of `signatures_openpgp_verify`, raw until the executor checks them. */
export type VerifyOpenpgpArguments = Readonly<
  Partial<Record<"message" | "publicKey" | "fingerprint", unknown>>
>;

/** Said after every verdict: a valid signature names a key, not a person. */
const TRUST_LINE =
  "Trust: only the math and the key's own bindings were checked. Who holds the key is what the fingerprint is for";

/**
 * Escapes one character as JSON does, a surrogate pair for one past the BMP.
 * @param character - One code point
 * @returns {string} `\\u` and four hex digits, twice for a pair
 */
function escapeCharacter(character: string): string {
  const point = character.codePointAt(0) ?? 0;
  const offset = point - 0x10000;
  const units = offset < 0 ? [point] : [0xd800 + (offset >> 10), 0xdc00 + (offset & 0x3ff)];
  return units.map((unit) => `\\u${unit.toString(16).padStart(4, "0")}`).join("");
}

/**
 * Quotes text on one line, escaping what JSON leaves raw: C1, U+2028, bidi controls.
 * @param text - User ID or signed text
 * @returns {string} A JSON string literal
 */
function quoted(text: string): string {
  return JSON.stringify(text).replaceAll(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, escapeCharacter);
}

/**
 * One line about a key, its facts in a fixed order.
 * @param label - `Primary key` or `Subkey`
 * @param key - The key
 * @returns {string} The line
 */
function keyLine(label: string, key: OpenPGPKey): string {
  const flags = key.flags === undefined ? "flags unknown" : key.flags.join(", ") || "no flags";
  const parts = [`v${key.version}`, key.algorithm, `created ${key.created}`, flags];
  if (key.expires !== undefined) parts.push(`expires ${key.expires}`);
  if (key.revoked !== undefined) {
    const { at, reason } = key.revoked;
    parts.push(`revoked ${at}${reason === undefined ? "" : ` (${reason})`}`);
  }
  return `${label}: ${key.fingerprint} (${parts.join(", ")})`;
}

/**
 * Lines about a key block, user IDs quoted.
 * @param inspection - The key block
 * @returns {string[]} One fact each
 */
function keyLines(inspection: OpenPGPKeyInspection): string[] {
  const { primary, userIds, uncertifiedUserIds, subkeys, unreadSubkeys } = inspection;
  const leftOut = `Left out ${uncertifiedUserIds} user IDs the key never certified`;
  const unread = `Left out ${unreadSubkeys} subkeys of a kind not read here`;
  return [
    keyLine("Primary key", primary),
    ...userIds.map((id) => `User ID: ${quoted(id)}`),
    ...(uncertifiedUserIds > 0 ? [leftOut] : []),
    ...subkeys.map((subkey) => `${keyLine("Subkey", subkey)}${subkey.bound ? "" : ", not bound"}`),
    ...(unreadSubkeys > 0 ? [unread] : []),
  ];
}

/**
 * Lines about a signed message, the text quoted on one line.
 * @param inspection - The message
 * @returns {string[]} One fact each
 */
function messageLines(inspection: OpenPGPMessageInspection): string[] {
  const signatures = inspection.signatures.map(
    ({ version, algorithm, hash, created, issuer = "an unnamed key" }) =>
      `Signature: v${version} ${algorithm} over ${hash}, made ${created} by ${issuer}`,
  );
  const warnings = inspection.warnings.map((warning) => `Warning: ${warning}`);
  return [`Signed text: ${quoted(inspection.text)}`, ...signatures, ...warnings];
}

/**
 * Reads an OpenPGP public key block or a cleartext signed message without judging a signature.
 * @param armor - The armored block
 * @returns {ToolResult<OpenpgpInspectionDetails>} Keys and user IDs, or signed text and signers
 */
export function inspectOpenpgp(armor: unknown): ToolResult<OpenpgpInspectionDetails> {
  const inspection = inspect(boundedString(armor, { name: "armor", maximum: MAX_OPENPGP_LENGTH }));
  if (inspection.kind === "public-key") return result(keyLines(inspection), inspection);
  const { text, ...rest } = inspection;
  return result(messageLines(inspection), { ...rest, signedText: text });
}

/** What the expected fingerprint says about the key. */
const IDENTITY_LINES = {
  match: "Identity: match, the key has the fingerprint you expected",
  mismatch: "Identity: mismatch, this is not the key you expected",
  unchecked: "Identity: unchecked, pass the fingerprint you trust to tie the key to someone",
} as const;

/**
 * Names the key that signed, when it is not the primary one.
 * @param verdict - The verification
 * @returns {string[]} The signing subkey, the claimed issuer when no key was found, or nothing
 */
function signerLines(verdict: OpenPGPVerification): string[] {
  const { signingFingerprint, primaryFingerprint, issuer } = verdict;
  if (signingFingerprint === undefined) return issuer === undefined ? [] : [`Issuer: ${issuer}`];
  if (signingFingerprint === primaryFingerprint) return [];
  return [`Signing subkey: ${signingFingerprint}`];
}

/**
 * Verifies a cleartext signed message against a key block and an optional fingerprint.
 * @param args - The signed message, the armored public key and the expected fingerprint
 * @returns {ToolResult<OpenpgpVerificationDetails>} Verdict, identity, fingerprints and warnings
 */
export function verifyOpenpgp(
  args: VerifyOpenpgpArguments,
): ToolResult<OpenpgpVerificationDetails> {
  const message = boundedString(args.message, { name: "message", maximum: MAX_OPENPGP_LENGTH });
  const publicKey = boundedString(args.publicKey, {
    name: "publicKey",
    maximum: MAX_OPENPGP_LENGTH,
  });
  const fingerprint = optionalString(args.fingerprint, "fingerprint");
  const verdict = verify(message, {
    publicKey,
    ...(fingerprint === undefined ? {} : { fingerprint }),
  });
  const { state, version, algorithm, hash, reason } = verdict;
  const head = `Signature is ${state} (v${version} ${algorithm}, ${hash})`;
  const lines = [
    reason === undefined ? head : `${head}: ${reason}`,
    IDENTITY_LINES[verdict.identity],
    `Primary key: ${verdict.primaryFingerprint}`,
    ...signerLines(verdict),
    `Signed: ${verdict.created}`,
    ...verdict.warnings.map((warning) => `Warning: ${warning}`),
    TRUST_LINE,
  ];
  const { text, ...rest } = verdict;
  return result(lines, { ...rest, signedText: text });
}
