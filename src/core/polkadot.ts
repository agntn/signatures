import { base58 } from "@agntn/encodings/base58";
import { blake2b } from "@agntn/hashes/blake2b";
import { concatBytes, equalBytes } from "./bytes.ts";
import { decodePublicKey, recoverKey } from "./ecdsa.ts";
import { readEd25519Key, signEd25519, verifyEd25519 } from "./ed25519.ts";
import { messageBytes, type Message } from "./message.ts";
import { assertVerification, readPrivateKey, type Verification } from "./options.ts";
import { signSr25519, verifySr25519 } from "./sr25519.ts";
import { SIGNATURE_BYTES, readBase64, readHex } from "./text.ts";

/** Curves a Substrate account signs with here. */
export type Scheme = "sr25519" | "ed25519";

/** Curves a signature is checked under. */
export type VerifyScheme = Scheme | "ecdsa";

/** The key that signs and its curve. */
export interface SignOptions {
  /** The 32-byte mini secret or seed, or on sr25519 the 64-byte secret past a soft junction. */
  readonly privateKey: Uint8Array;
  /** Default: sr25519, what Polkadot wallets use. */
  readonly scheme?: Scheme;
}

/** The signature, who should have made it, and the curve when it is known. */
export type VerifyOptions = Verification & {
  /** Left out, any curve passes. */
  readonly scheme?: VerifyScheme;
};

/** What a signature is checked against. */
interface AccountCheck {
  readonly message: Uint8Array;
  /** The 32-byte account. */
  readonly publicKey: Uint8Array;
}

/** A curve of a `MultiSignature`. */
interface Curve {
  readonly scheme: VerifyScheme;
  /** Bytes of a signature. */
  readonly length: number;
  readonly holds: (signature: Uint8Array, check: Readonly<AccountCheck>) => boolean;
}

/** A signature the way one curve reads it. */
interface Reading {
  readonly curve: Curve;
  readonly bytes: Uint8Array;
}

/** The curves in the order `MultiSignature` numbers them in its first byte. */
const CURVES: readonly Curve[] = [
  { scheme: "ed25519", length: SIGNATURE_BYTES, holds: verifyEd25519 },
  { scheme: "sr25519", length: SIGNATURE_BYTES, holds: verifySr25519 },
  { scheme: "ecdsa", length: SIGNATURE_BYTES + 1, holds: verifyEcdsa },
];

/** What the polkadot.js extension wraps around a message before `signRaw` signs it. */
const WRAP_OPEN = new TextEncoder().encode("<Bytes>");
const WRAP_CLOSE = new TextEncoder().encode("</Bytes>");

/** Opens a message an Ethereum wallet framed already, which polkadot.js leaves alone. */
const ETHEREUM_OPEN = new TextEncoder().encode("\u0019Ethereum Signed Message:\n");

/** What every SS58 checksum hashes in front of the prefix and the account. */
const CHECKSUM_CONTEXT = "SS58PRE";

/** Network prefixes SS58 keeps in reserve, so no address carries one. */
const RESERVED_PREFIXES: readonly number[] = [46, 47];

/** Bytes of an account: the ed25519 or sr25519 public key itself, or the hash of an ecdsa one. */
const ACCOUNT_BYTES = 32;

/** Bytes of a compressed ecdsa key. */
const ECDSA_KEY_BYTES = 33;

/** Checksum bytes SS58 keeps after a 32-byte account. */
const CHECKSUM_BYTES = 2;

/** Longest SS58 address of a 32-byte account. */
const MAX_ADDRESS_LENGTH = 50;

/**
 * Takes `<Bytes>` off a message.
 * @param bytes - The message
 * @returns {Uint8Array | undefined} What is inside, undefined when it isn't wrapped
 */
function unwrap(bytes: Uint8Array): Uint8Array | undefined {
  const wrapped =
    bytes.length >= WRAP_OPEN.length + WRAP_CLOSE.length &&
    equalBytes(bytes.subarray(0, WRAP_OPEN.length), WRAP_OPEN) &&
    equalBytes(bytes.subarray(-WRAP_CLOSE.length), WRAP_CLOSE);
  return wrapped ? bytes.subarray(WRAP_OPEN.length, -WRAP_CLOSE.length) : undefined;
}

/**
 * Wraps a message in `<Bytes>` the way polkadot.js `u8aWrapBytes` does: once and no more, and not
 * behind Ethereum's preamble.
 * @param bytes - The message
 * @returns {Uint8Array} The bytes a wallet signs
 */
function wrap(bytes: Uint8Array): Uint8Array {
  const framed =
    unwrap(bytes) !== undefined ||
    equalBytes(bytes.subarray(0, ETHEREUM_OPEN.length), ETHEREUM_OPEN);
  return framed ? bytes : concatBytes(WRAP_OPEN, bytes, WRAP_CLOSE);
}

/**
 * Checks an ecdsa signature, `r||s` and a recovery id over BLAKE2b-256. The account is a hash of
 * the key, so the key comes out of the signature first.
 * @param signature - 65 bytes
 * @param check - The signed bytes and the account
 * @returns {boolean} Whether a key of that account made it
 */
function verifyEcdsa(signature: Uint8Array, check: Readonly<AccountCheck>): boolean {
  try {
    const key = recoverKey(signature.subarray(0, SIGNATURE_BYTES), {
      digest: blake2b(check.message, ACCOUNT_BYTES),
      recovery: signature[SIGNATURE_BYTES] ?? 0,
    });
    return equalBytes(blake2b(key, ACCOUNT_BYTES), check.publicKey);
  } catch {
    return false;
  }
}

/**
 * Reads a signature under every curve it fits: bare, or behind the byte that numbers its curve,
 * which polkadot.js writes when asked for `withType`.
 * @param signature - Hex or base64
 * @returns {Reading[]} One reading per curve, empty for anything else
 */
function readSignatures(signature: string): Reading[] {
  const bytes = readHex(signature) ?? readBase64(signature) ?? new Uint8Array(0);
  return CURVES.flatMap((curve, index) => {
    if (bytes.length === curve.length) return [{ curve, bytes }];
    const typed = bytes.length === curve.length + 1 && bytes[0] === index;
    return typed ? [{ curve, bytes: bytes.subarray(1) }] : [];
  });
}

/**
 * Refuses text that is no signature of a Substrate account.
 * @param signature - Signature text
 * @throws {TypeError} Unless it is 64 bytes, 65 on ecdsa, with or without the curve's byte in front
 */
export function assertSignature(signature: string): void {
  if (readSignatures(signature).length > 0) return;
  throw new TypeError("Signature must be 64 bytes of hex or base64, 65 on ecdsa");
}

/**
 * Reads the account of a public key.
 * @param publicKey - Hex: 32 bytes on sr25519 and ed25519, a compressed SEC1 key on ecdsa
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the text is no such key
 */
function readAccount(publicKey: string): Uint8Array {
  if (readHex(publicKey)?.length !== ECDSA_KEY_BYTES) return readEd25519Key(publicKey, "Polkadot");
  return blake2b(decodePublicKey(publicKey), ACCOUNT_BYTES);
}

/**
 * Reads the account out of an SS58 address of any Substrate chain, which only wraps it in a network
 * prefix and a checksum.
 * @param address - The SS58 address
 * @returns {Uint8Array} 32 bytes
 * @throws {RangeError} When the text is no SS58 address of a 32-byte account
 */
function readAddress(address: string): Uint8Array {
  let bytes: Uint8Array = new Uint8Array(0);
  try {
    if (address.length <= MAX_ADDRESS_LENGTH) bytes = base58.decode(address);
  } catch {
    /** Stays empty, which the length check below refuses. */
  }
  /** A first byte below 64 is the prefix itself, below 128 it opens a prefix of two. */
  const first = bytes[0] ?? 0xff;
  const start = first < 64 ? 1 : 2;
  const body = bytes.subarray(0, start + ACCOUNT_BYTES);
  const context = new TextEncoder().encode(CHECKSUM_CONTEXT);
  const checksum = blake2b(concatBytes(context, body), 64).subarray(0, CHECKSUM_BYTES);
  const taken = first < 128 && !RESERVED_PREFIXES.includes(first);
  if (taken && equalBytes(bytes, concatBytes(body, checksum))) {
    if (body.length === start + ACCOUNT_BYTES) return body.subarray(start);
  }
  throw new RangeError("A Polkadot address is SS58 over a 32-byte account, checksum included");
}

/**
 * Reads the curve that signs.
 * @param scheme - Option value
 * @returns {Scheme} The curve, sr25519 when left out
 * @throws {RangeError} When it is neither sr25519 nor ed25519
 */
export function readScheme(scheme: Scheme = "sr25519"): Scheme {
  if (scheme === "sr25519" || scheme === "ed25519") return scheme;
  throw new RangeError(`Polkadot signs here by sr25519 or ed25519, not ${JSON.stringify(scheme)}`);
}

/**
 * Signs a message wrapped in `<Bytes>`, as the polkadot.js extension does in `signRaw`.
 * @param message - Text or bytes
 * @param options - The private key as raw bytes, and its curve
 * @returns {string} 64 bytes as 0x hex; sr25519 draws a nonce, so it differs every time
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the key has the wrong length or the scheme is neither curve
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey, scheme })");
  const scheme = readScheme(options.scheme);
  const bytes = wrap(messageBytes(message));
  if (scheme === "sr25519") return `0x${signSr25519(bytes, privateKey).toHex()}`;
  if (privateKey.length === 64) {
    throw new RangeError("A 64-byte secret is an sr25519 key; ed25519 takes the 32-byte seed");
  }
  return `0x${signEd25519(bytes, privateKey).toHex()}`;
}

/**
 * Checks a signature over the wrapped or the bare message, like polkadot.js `signatureVerify`: on
 * any curve, with or without the byte that names it.
 * @param message - The signed message
 * @param options - The signature, who should have made it, and the curve if it is known
 * @returns {boolean} Whether they did; false for a signature that does not read
 * @throws {TypeError} When the options name no signature, or not exactly one signer
 * @throws {RangeError} When the address or the public key does not read, or the scheme is unknown
 */
export function verify(message: Message, options: VerifyOptions): boolean {
  assertVerification(options, "verify(message, { signature, address })");
  const { scheme } = options;
  if (scheme !== undefined && !CURVES.some((curve) => curve.scheme === scheme)) {
    throw new RangeError(
      `Polkadot checks sr25519, ed25519 or ecdsa, not ${JSON.stringify(scheme)}`,
    );
  }
  const publicKey =
    options.address === undefined ? readAccount(options.publicKey) : readAddress(options.address);
  const bytes = messageBytes(message);
  const forms = [wrap(bytes), unwrap(bytes) ?? bytes];
  return readSignatures(options.signature)
    .filter(({ curve }) => scheme === undefined || curve.scheme === scheme)
    .some((reading) =>
      forms.some((form) => reading.curve.holds(reading.bytes, { message: form, publicKey })),
    );
}
