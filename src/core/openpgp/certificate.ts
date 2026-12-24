import { concatBytes, equalBytes } from "../bytes.ts";
import { checkMath, hashAlgorithm, hashName, isWeakHash, minimumDigestBits } from "./algorithms.ts";
import {
  type Certificate,
  type PublicKey,
  type UserId,
  frameKey,
  frameUserAttribute,
  frameUserId,
} from "./keys.ts";
import { type Signature, signatureDigest } from "./signatures.ts";

/** What the self-signatures say about one key. */
export interface KeyState {
  readonly key: PublicKey;
  /** First byte of the key flags, undefined when no self-signature carries them. */
  readonly flags?: number;
  /** Expiry in seconds since 1970. */
  readonly expires?: number;
  readonly revoked?: { readonly at: number; readonly code?: number };
  /** MD5, SHA1 or RIPEMD160 when the self-signature this state comes from uses one. */
  readonly weakHash?: string;
}

/** The primary key, plus whether any self-signature on it holds up. */
export interface PrimaryState extends KeyState {
  readonly selfSigned: boolean;
}

/** A subkey, plus whether the primary binds it and, for signing, whether it signs back. */
export interface SubkeyState extends KeyState {
  readonly bound: boolean;
  readonly backSigned: boolean;
  /** MD5, SHA1 or RIPEMD160 when every back signature that holds uses one. */
  readonly weakBackHash?: string;
}

/** The certificate after every self-signature was checked. */
export interface CertificateState {
  readonly primary: PrimaryState;
  /** User IDs the primary key certifies, UTF-8 decoded. */
  readonly userIds: readonly string[];
  /** User IDs with no valid self-certification, which say nothing about the key. */
  readonly uncertifiedUserIds: number;
  readonly subkeys: readonly SubkeyState[];
}

/** Most self-signature checks per key block. Forged ones cost real math, 128 is about a second. */
const MAX_CHECKS = 128;

/** Builds what a self-signature signs, only once its math has to run. */
type SignedData = () => Uint8Array;

/** Checks a self-signature against a key and the data it signs, within the block's budget. */
type Check = (signature: Signature, key: PublicKey, data: SignedData) => boolean;

/** Runs the math of a self-signature once per call, throwing once the call used up its budget. */
export type Budget = Check;

/** Public key algorithms that sign, RFC 9580 Table 18. RSA Encrypt-Only (2) is not one. */
const SIGNING_ALGORITHMS = new Set([1, 3, 17, 19, 22, 27, 28]);

/** Key flag 0x02: the key may sign data. */
export const SIGN_FLAG = 0x02;

/**
 * Whether a signature names the key as its issuer. One that names no issuer gets tried anyway.
 * @param signature - The signature
 * @param key - Candidate issuer
 * @returns {boolean} Whether the key may have made it
 */
export function issuedBy(signature: Signature, key: PublicKey): boolean {
  if (signature.issuerFingerprint !== undefined)
    return equalBytes(signature.issuerFingerprint, key.fingerprint);
  if (signature.issuerKeyId !== undefined) return equalBytes(signature.issuerKeyId, key.keyId);
  return true;
}

/**
 * Whether the signature algorithm signs and fits the key: RSA as 1 or 3, the rest as themselves.
 * @param key - Signing key
 * @param algorithm - Algorithm ID on the signature
 * @returns {boolean} Whether they fit
 */
export function fitsKey(key: PublicKey, algorithm: number): boolean {
  if (!SIGNING_ALGORITHMS.has(algorithm)) return false;
  if (key.algorithm === 1 || key.algorithm === 3) return algorithm === 1 || algorithm === 3;
  return algorithm === key.algorithm;
}

/**
 * Why a signature fails, whatever its type. Undefined when it holds.
 * @param signature - The signature
 * @param key - Key that should have made it
 * @param data - Signed data
 * @returns {string | undefined} Why it fails, undefined when it holds
 * @throws {RangeError} When its hash isn't one this module computes
 */
export function failure(
  signature: Signature,
  key: PublicKey,
  data: Uint8Array,
): string | undefined {
  if (signature.unknownCritical !== undefined) {
    return `The signature carries a critical subpacket of type ${signature.unknownCritical} that this verifier doesn't know`;
  }
  if (signature.version !== key.version) {
    return `A version ${signature.version} signature can't come from a version ${key.version} key`;
  }
  if (!fitsKey(key, signature.algorithm)) return "The signature algorithm doesn't match the key";
  if (signature.created < key.created) return "The signature is older than the key that made it";
  const digest = signatureDigest(signature, data);
  if (!equalBytes(digest.slice(0, 2), signature.left16))
    return "The text doesn't match what was signed";
  const hash = hashAlgorithm(signature.hashId);
  const floor = minimumDigestBits(key.material);
  if (digest.length * 8 < floor) {
    return `${hash.name} is too short for this key, RFC 9580 asks for at least ${floor} bits`;
  }
  const math = { algorithm: signature.algorithm, value: signature.value, digest, hash };
  return checkMath(key.material, math)
    ? undefined
    : "The signature doesn't verify against this key";
}

/**
 * Whether a signature holds, treating a hash this module can't compute as not holding.
 * @param signature - The signature
 * @param key - Key that should have made it
 * @param data - Signed data
 * @returns {boolean} Whether it holds
 */
function holds(signature: Signature, key: PublicKey, data: Uint8Array): boolean {
  try {
    return failure(signature, key, data) === undefined;
  } catch {
    return false;
  }
}

/**
 * Starts the budget for one call, shared by every evaluation in it. A signature sits in one place
 * of the block, so its key and data never change and the second time costs nothing.
 * @returns {Budget} The memoized check
 * @throws {RangeError} From the check, past 128 signatures
 */
export function createBudget(): Budget {
  const known = new Map<Signature, boolean>();
  return (signature, key, data) => {
    const cached = known.get(signature);
    if (cached !== undefined) return cached;
    if (known.size === MAX_CHECKS) {
      throw new RangeError(`OpenPGP key block needs more than ${MAX_CHECKS} self-signature checks`);
    }
    const result = holds(signature, key, data());
    known.set(signature, result);
    return result;
  };
}

/**
 * Whether a signature had expired by the given time, from its subpacket 3.
 * @param signature - The signature
 * @param at - Seconds since 1970
 * @returns {boolean} Whether it no longer counts then
 */
export function expiredAt(signature: Signature, at: number): boolean {
  const after = signature.expiresAfter ?? 0;
  return after > 0 && signature.created + after <= at;
}

/**
 * Drops self-signatures expired by `at`, not ones made after it: GnuPG keeps only the renewed one.
 * @param at - Time the key is judged at, seconds since 1970
 * @param budget - The call's budget
 * @returns {Check} The check
 */
function createCheck(at: number, budget: Budget): Check {
  return (signature, key, data) => !expiredAt(signature, at) && budget(signature, key, data);
}

/** Primary key, signed data and budget for checking self-signatures. */
interface Scope {
  readonly primary: PublicKey;
  readonly data: SignedData;
  readonly check: Check;
}

/**
 * The newest signature of the given types that the primary key made and that holds.
 * @param signatures - Candidates
 * @param types - Signature Type IDs to accept
 * @param scope - Primary key, what they sign and the block's budgeted check
 * @returns {Signature | undefined} The newest valid one
 */
function newestSelf(
  signatures: readonly Signature[],
  types: readonly number[],
  scope: Scope,
): Signature | undefined {
  const { primary, data, check } = scope;
  return signatures
    .filter((signature) => types.includes(signature.type) && issuedBy(signature, primary))
    .toSorted((a, b) => b.created - a.created)
    .find((signature) => check(signature, primary, data));
}

/**
 * Flags, expiry and revocation from self-signatures and a revocation. Each property comes from the
 * first signature that carries it.
 * @param key - The key they describe
 * @param bindings - Valid self-signatures, the one to believe first in front
 * @param revocation - Valid revocation, if any
 * @returns {KeyState} The key's state
 */
function stateOf(
  key: PublicKey,
  bindings: readonly Signature[],
  revocation: Signature | undefined,
): KeyState {
  const flagged = bindings.find((signature) => signature.keyFlags !== undefined);
  /** GnuPG takes an expiry of 0 as none given, and looks on. */
  const timed = bindings.find((signature) => (signature.keyExpiresAfter ?? 0) > 0);
  const expiresAfter = timed?.keyExpiresAfter ?? 0;
  const weakHash = weakHashOf(flagged ?? strongFirst(bindings)[0]);
  return {
    key,
    ...(flagged?.keyFlags === undefined ? {} : { flags: flagged.keyFlags }),
    ...(expiresAfter > 0 ? { expires: key.created + expiresAfter } : {}),
    ...(revocation === undefined ? {} : { revoked: revokedAt(revocation) }),
    ...(weakHash === undefined ? {} : { weakHash }),
  };
}

/**
 * Puts signatures over a hash RFC 9580 still accepts in front, the order kept otherwise.
 * @param signatures - Any signatures
 * @returns {Signature[]} The same ones
 */
function strongFirst(signatures: readonly Signature[]): Signature[] {
  return signatures.toSorted((a, b) => Number(isWeakHash(a.hashId)) - Number(isWeakHash(b.hashId)));
}

/**
 * Names the weak hash of a signature.
 * @param signature - The signature, if any
 * @returns {string | undefined} The hash name when it's one RFC 9580 calls weak
 */
function weakHashOf(signature: Signature | undefined): string | undefined {
  return signature !== undefined && isWeakHash(signature.hashId)
    ? hashName(signature.hashId)
    : undefined;
}

/**
 * When a revocation was made, and why.
 * @param revocation - The revocation signature
 * @returns {{ at: number; code?: number }} Time and reason code
 */
function revokedAt(revocation: Signature): { at: number; code?: number } {
  return revocation.revocationCode === undefined
    ? { at: revocation.created }
    : { at: revocation.created, code: revocation.revocationCode };
}

/** Certification types, 0x10 to 0x13, RFC 9580 §5.2.1. */
const CERTIFICATIONS = [0x10, 0x11, 0x12, 0x13];

/** A certified user ID or User Attribute and the self-signature that certifies it. */
interface Certified {
  readonly id: UserId;
  readonly signature: Signature;
}

/**
 * Newest valid self-signature of the types, unless a newer 0x30 revokes it (§5.2.1.13, §5.2.3.20).
 * @param signatures - Candidates and their revocations
 * @param types - Signature Type IDs to accept
 * @param scope - Primary key, what they sign and the block's budgeted check
 * @returns {Signature | undefined} The signature that stands
 */
function standing(
  signatures: readonly Signature[],
  types: readonly number[],
  scope: Scope,
): Signature | undefined {
  const signature = newestSelf(signatures, types, scope);
  if (signature === undefined || !signature.revocable) return signature;
  const revocation = newestSelf(signatures, [0x30], scope);
  return revocation !== undefined && revocation.created >= signature.created
    ? undefined
    : signature;
}

/**
 * User IDs or User Attributes with a standing self-certification.
 * @param components - User IDs or User Attributes
 * @param frame - Their framing, 0xB4 or 0xD1
 * @param context - Primary key and the block's budgeted check
 * @returns {Certified[]} The certified ones
 */
function certifiedOf(
  components: readonly UserId[],
  frame: (body: Uint8Array) => Uint8Array,
  context: { readonly primary: PublicKey; readonly check: Check },
): Certified[] {
  const framedKey = frameKey(context.primary);
  return components.flatMap((id) => {
    const data: SignedData = () => concatBytes(framedKey, frame(id.id));
    const signature = standing(id.signatures, CERTIFICATIONS, { ...context, data });
    return signature === undefined ? [] : [{ id, signature }];
  });
}

/**
 * Self-signatures with the primary key's flags and expiry, RFC 9580 §5.2.3.10, in the order GnuPG
 * believes them: the direct key signature, which speaks for the whole key, then the newest one on a
 * user ID. A version 6 key takes nothing but the first.
 * @param certificate - The certificate
 * @param certified - Certified user IDs, or User Attributes when there are none
 * @param check - The block's budgeted check
 * @returns {Signature[]} The signatures to read properties from, empty when nothing holds the key
 */
function primaryBindings(
  certificate: Certificate,
  certified: readonly Certified[],
  check: Check,
): Signature[] {
  const { primary } = certificate;
  const data: SignedData = () => frameKey(primary);
  const direct = standing(certificate.direct, [0x1f], { primary, data, check });
  const whole = direct === undefined ? [] : [direct];
  if (primary.version === 6) return whole;
  const perUserId = certified.map((entry) => entry.signature);
  return [...whole, ...perUserId.toSorted((a, b) => b.created - a.created)];
}

/**
 * The embedded 0x19 a signing subkey signs back with, which RFC 9580 §5.2.1.9 requires.
 * @param binding - The subkey binding signature
 * @param subkey - The subkey
 * @param scope - Framed primary key and subkey as data, and the block's budgeted check
 * @returns {Signature | undefined} One that holds, over a weak hash only when no other does
 */
function backSignature(binding: Signature, subkey: PublicKey, scope: Scope): Signature | undefined {
  return strongFirst(binding.embedded).find(
    (back) => back.type === 0x19 && issuedBy(back, subkey) && scope.check(back, subkey, scope.data),
  );
}

/**
 * Checks a subkey's binding, back signature and revocation.
 * @param certificate - The certificate
 * @param subkey - Which subkey
 * @param check - The block's budgeted check
 * @returns {SubkeyState} The subkey's state
 */
function subkeyState(
  certificate: Certificate,
  subkey: Certificate["subkeys"][number],
  check: Check,
): SubkeyState {
  const data: SignedData = () => concatBytes(frameKey(certificate.primary), frameKey(subkey.key));
  const scope = { primary: certificate.primary, data, check };
  const binding = newestSelf(subkey.signatures, [0x18], scope);
  const revocation = newestSelf(subkey.signatures, [0x28], scope);
  const state = stateOf(subkey.key, binding === undefined ? [] : [binding], revocation);
  const signs = state.flags === undefined || (state.flags & SIGN_FLAG) !== 0;
  const back = binding && signs ? backSignature(binding, subkey.key, scope) : undefined;
  const weakBackHash = weakHashOf(back);
  return {
    ...state,
    bound: binding !== undefined,
    backSigned: back !== undefined,
    ...(weakBackHash === undefined ? {} : { weakBackHash }),
  };
}

/**
 * Checks every self-signature as of one moment. Third-party ones need keys the caller didn't pass.
 * @param certificate - The certificate
 * @param options - When to judge the key, and the call's budget
 * @returns {CertificateState} What the key's own signatures establish
 * @throws {RangeError} When the block needs more than 128 self-signature checks
 */
export function evaluateCertificate(
  certificate: Certificate,
  options: { readonly at: number; readonly budget: Budget },
): CertificateState {
  const check = createCheck(options.at, options.budget);
  const context = { primary: certificate.primary, check };
  const certified = certifiedOf(certificate.userIds, frameUserId, context);
  const attributes = certifiedOf(certificate.userAttributes, frameUserAttribute, context);
  const named = certified.length > 0 ? certified : attributes;
  const bindings = primaryBindings(certificate, named, check);
  const revocation = newestSelf(certificate.direct, [0x20], {
    primary: certificate.primary,
    data: () => frameKey(certificate.primary),
    check,
  });
  const decoder = new TextDecoder();
  return {
    primary: {
      ...stateOf(certificate.primary, bindings, revocation),
      selfSigned: bindings.length > 0,
    },
    userIds: certified.map((entry) => decoder.decode(entry.id.id)),
    uncertifiedUserIds: certificate.userIds.length - certified.length,
    subkeys: certificate.subkeys.map((subkey) => subkeyState(certificate, subkey, check)),
  };
}
