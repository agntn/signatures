import { mod } from "@agntn/curves";
import {
  addPoints,
  ed25519 as curve,
  isIdentity,
  isTorsionFree,
  isValidPoint,
  multiplyGenerator,
  multiplyPoint,
  reduceScalar as reduceHex,
} from "@agntn/curves/ed25519";
import { base58 } from "@agntn/encodings/base58";
import { keccak256 } from "@agntn/hashes/keccak";
import { bytesToNumberLE, concatBytes, equalBytes, numberToBytesBE, randomBytes } from "./bytes.ts";
import { leb128 } from "./lengths.ts";
import { messageBytes, type Message } from "./message.ts";
import { assertVerification, readPrivateKey, type Verification } from "./options.ts";
import { SIGNATURE_BYTES, readHex } from "./text.ts";

/** Which of the two keys behind an address signs. */
export type SigningKey = "spend" | "view";

/** The signature, who should have made it, and by which of their keys. */
export type VerifyOptions = Verification & {
  /** Left out, only the spend key gives a yes. `view` takes the key a wallet hands to watchers. */
  readonly signingKey?: SigningKey;
};

/** The key that signs and the address it signs for. */
export interface SignOptions {
  /** The private spend key, 32 raw bytes, reduced mod l when it isn't; the view key follows. */
  readonly privateKey: Uint8Array;
  /** `view` signs as `sign --view` does. Default: spend. */
  readonly signingKey?: SigningKey;
  /** Account of the subaddress that signs. Default: 0. */
  readonly account?: number;
  /** Index of the subaddress in its account; 0/0 is the standard address. Default: 0. */
  readonly addressIndex?: number;
}

/** The two public keys of an address. */
interface AddressKeys {
  /** The public spend key, 32 bytes. */
  readonly spend: Uint8Array;
  /** The public view key, 32 bytes. */
  readonly view: Uint8Array;
}

/** A signature split into its version and bytes. */
interface MoneroSignature {
  readonly v2: boolean;
  /** 64 bytes, `c` then `r`, both little endian. */
  readonly bytes: Uint8Array;
}

/**
 * Network bytes an address of each length opens with on mainnet, testnet and stagenet: 69 bytes
 * for standard and subaddresses, 77 for integrated ones, which add a payment ID after the keys.
 */
const ADDRESS_VERSIONS: Readonly<Record<number, readonly number[]>> = {
  69: [18, 42, 53, 63, 24, 36],
  77: [19, 54, 25],
};

/** The largest multiple of l that fits in 32 bytes; draws at or above it would bias the key. */
const DRAW_LIMIT = 15n * curve.l;

/** Bytes of the keccak256 checksum at the end of an address. */
const CHECKSUM_BYTES = 4;

/** Characters of the longest address. */
const MAX_ADDRESS_LENGTH = 106;

/** The largest account or address index, since wallet2 keeps both as uint32. */
const MAX_SUBADDRESS_INDEX = 0xffffffff;

/** Domain tag wallet2 hashes in front of the view key for every subaddress. */
const SUBADDRESS_TAG = "SubAddr\0";

/** Domain tag `get_message_hash` opens every SigV2 digest with, the NUL included. */
const MESSAGE_TAG = "MoneroMessageSignature\0";

/** The mode byte SigV2 hashes, so a signature by one key never passes as the other's. */
const SIGNING_MODES: Readonly<Record<SigningKey, number>> = { spend: 0, view: 1 };

/** Header of the signatures wallet2 writes today, bound to both keys and the mode. */
const SIGNATURE_V2 = "SigV2";

/** Header of the older signatures over the bare keccak256 of the message, still read by wallets. */
const SIGNATURE_V1 = "SigV1";

/** Monero's base58: every eight bytes as eleven characters, whatever their value. */
const BLOCKS = { blocks: true } as const;

/** Characters of a signature: the header, then 64 bytes in block base58. */
const SIGNATURE_LENGTH = 93;

/**
 * Reduces 32 little-endian bytes mod l, as Monero's `sc_reduce32` does before a key is used.
 * @param bytes - 32 bytes read as a little-endian number
 * @returns {bigint} The scalar
 */
function reduceScalar(bytes: Uint8Array): bigint {
  return reduceHex(bytes.toHex());
}

/**
 * Writes a scalar the way Monero stores keys.
 * @param scalar - From 0 to l minus 1
 * @returns {Uint8Array} 32 little-endian bytes
 */
function scalarBytes(scalar: bigint): Uint8Array {
  return numberToBytesBE(scalar, 32).toReversed();
}

/**
 * Draws a scalar like Monero's `random32_unbiased`: below 15l, reduced mod l, never zero.
 * @returns {bigint} The scalar
 */
function randomScalar(): bigint {
  for (;;) {
    const draw = bytesToNumberLE(randomBytes(32));
    const scalar = mod(draw, curve.l);
    if (draw < DRAW_LIMIT && scalar !== 0n) return scalar;
  }
}

/**
 * Reads a private key, reduced to the spend key Monero would keep for those bytes.
 * @param privateKey - 32 bytes
 * @returns {bigint} The private spend key
 * @throws {RangeError} When the key is not 32 bytes or reduces to zero
 */
function spendScalar(privateKey: Uint8Array): bigint {
  if (privateKey.length !== 32) throw new RangeError("Monero private key must be 32 bytes");
  const scalar = reduceScalar(privateKey);
  if (scalar === 0n) throw new RangeError("Monero private key reduces to zero mod l");
  return scalar;
}

/**
 * A secret times G as 32 bytes, in the same steps for any scalar.
 * @param secret - A scalar from 1 to l minus 1
 * @returns {Uint8Array} The public key
 */
function timesG(secret: bigint): Uint8Array {
  return Uint8Array.fromHex(multiplyGenerator(secret));
}

/**
 * Writes an account or address index as the four little-endian bytes wallet2 hashes.
 * @param value - The index
 * @param name - What the index is, for the error
 * @returns {Uint8Array} Four bytes
 * @throws {RangeError} When the index is not an integer from 0 to 2^32 - 1
 */
function indexBytes(value: number, name: string): Uint8Array {
  if (!Number.isInteger(value) || value < 0 || value > MAX_SUBADDRESS_INDEX) {
    throw new RangeError(`Monero ${name} must be an integer from 0 to ${MAX_SUBADDRESS_INDEX}`);
  }
  const bytes = new Uint8Array(4);
  new DataView(bytes.buffer).setUint32(0, value, true);
  return bytes;
}

/**
 * The secrets `wallet2::sign` uses: the wallet's own `b` and `a` at 0/0, else `b + m` and
 * `a * (b + m)`, where `m` hashes the view key with both indices.
 * @param spend - The wallet's private spend key `b`
 * @param account - The account, the major index
 * @param addressIndex - The address within it, the minor index
 * @returns {readonly [bigint, bigint]} The spend secret, then the view secret
 * @throws {RangeError} When an index falls outside 0 to 2^32 - 1
 */
function addressSecrets(
  spend: bigint,
  account: number,
  addressIndex: number,
): readonly [bigint, bigint] {
  const view = reduceScalar(keccak256(scalarBytes(spend)));
  const tag = new TextEncoder().encode(SUBADDRESS_TAG);
  const indices = concatBytes(
    indexBytes(account, "account"),
    indexBytes(addressIndex, "address index"),
  );
  if (account === 0 && addressIndex === 0) return [spend, view];
  const m = reduceScalar(keccak256(concatBytes(tag, scalarBytes(view), indices)));
  const subSpend = mod(spend + m, curve.l);
  return [subSpend, mod(view * subSpend, curve.l)];
}

/**
 * The public keys of the address that signs, the form `verify` takes back.
 * @param options - The private spend key and the subaddress, as `sign` takes them
 * @returns {Uint8Array} The public spend key, then the public view key
 * @throws {RangeError} When the key or an index is out of range
 */
export function addressPublicKey(options: SignOptions): Uint8Array {
  const { privateKey, account = 0, addressIndex = 0 } = options;
  const [spend, view] = addressSecrets(spendScalar(privateKey), account, addressIndex);
  return concatBytes(timesG(spend), timesG(view));
}

/**
 * Splits the two public keys of an address, both checked like Monero's `check_address`: a point,
 * not the identity, in the main subgroup.
 * @param bytes - The public spend key, then the public view key
 * @returns {AddressKeys} Both keys
 * @throws {RangeError} When there are not 64 bytes or either half is no key Monero pays to
 */
function splitKeys(bytes: Uint8Array): AddressKeys {
  const keys = { spend: bytes.subarray(0, 32), view: bytes.subarray(32) };
  const sound = [keys.spend, keys.view].every((key) => {
    const point = key.toHex();
    return isValidPoint(point) && !isIdentity(point) && isTorsionFree(point);
  });
  if (bytes.length === 64 && sound) return keys;
  throw new RangeError(
    "A Monero public key is 64 bytes: the spend key, then the view key, both ed25519 points in the main subgroup",
  );
}

/**
 * Reads the public keys out of an address of any kind on any network.
 * @param address - Standard address, subaddress or integrated address
 * @returns {AddressKeys} The keys the address was built from
 * @throws {RangeError} When the text is no Monero address
 */
function readAddress(address: string): AddressKeys {
  let bytes: Uint8Array = new Uint8Array(0);
  try {
    if (address.length <= MAX_ADDRESS_LENGTH) bytes = base58.decode(address, BLOCKS);
  } catch {
    /** Stays empty, which the length check below refuses. */
  }
  const body = bytes.subarray(0, -CHECKSUM_BYTES);
  const versions = ADDRESS_VERSIONS[bytes.length] ?? [];
  const checksum = keccak256(body).subarray(0, CHECKSUM_BYTES);
  if (versions.includes(body[0] ?? -1) && equalBytes(checksum, bytes.subarray(body.length))) {
    return splitKeys(body.subarray(1, 65));
  }
  throw new RangeError("This is no Monero address, or its checksum misses");
}

/**
 * The SigV2 digest of `get_message_hash`: the tag, both public keys, the mode and the message.
 * @param message - The message bytes
 * @param keys - Both public keys of the address
 * @param mode - 0 when the spend key signs, 1 when the view key does
 * @returns {Uint8Array} 32 bytes of keccak256
 */
function messageHash(message: Uint8Array, keys: AddressKeys, mode: number): Uint8Array {
  return keccak256(
    concatBytes(
      new TextEncoder().encode(MESSAGE_TAG),
      keys.spend,
      keys.view,
      Uint8Array.of(mode),
      leb128(message.length),
      message,
    ),
  );
}

/**
 * The challenge of `generate_signature`: keccak256 of digest, key and commitment, mod l.
 * @param hash - The signed digest
 * @param key - The public key that signs, 32 bytes
 * @param commitment - The nonce point, 32 bytes
 * @returns {bigint} The scalar `c`
 */
function challenge(hash: Uint8Array, key: Uint8Array, commitment: Uint8Array): bigint {
  return reduceScalar(keccak256(concatBytes(hash, key, commitment)));
}

/**
 * Monero's `generate_signature`: a fresh nonce k, then `c` over kG and `r = k - c * secret`.
 * @param hash - The digest to sign
 * @param secret - The private key
 * @returns {Uint8Array} 64 bytes, `c` then `r`, both little endian
 */
function schnorrSign(hash: Uint8Array, secret: bigint): Uint8Array {
  const key = timesG(secret);
  for (;;) {
    const nonce = randomScalar();
    const c = challenge(hash, key, timesG(nonce));
    const r = mod(nonce - c * secret, curve.l);
    if (c !== 0n && r !== 0n) return concatBytes(scalarBytes(c), scalarBytes(r));
  }
}

/**
 * Monero's `check_signature`: canonical scalars, a commitment that isn't the identity, same `c`.
 * @param hash - The signed digest
 * @param key - The public key, already checked to be a point
 * @param signature - 64 bytes of `c` then `r`
 * @returns {boolean} Whether `key` signed `hash`
 */
function schnorrCheck(hash: Uint8Array, key: Uint8Array, signature: Uint8Array): boolean {
  const c = bytesToNumberLE(signature.subarray(0, 32));
  const r = bytesToNumberLE(signature.subarray(32));
  if (c === 0n || c >= curve.l || r >= curve.l) return false;
  const commitment = addPoints(multiplyPoint(key.toHex(), c), multiplyGenerator(r));
  return !isIdentity(commitment) && challenge(hash, key, Uint8Array.fromHex(commitment)) === c;
}

/**
 * Splits a signature into its version and bytes.
 * @param signature - `SigV1` or `SigV2`, then 64 bytes in Monero's block base58
 * @returns {MoneroSignature | undefined} Its parts, undefined for text no wallet would print
 */
function parse(signature: string): MoneroSignature | undefined {
  const header = signature.slice(0, SIGNATURE_V2.length);
  if (header !== SIGNATURE_V2 && header !== SIGNATURE_V1) return undefined;
  if (signature.length !== SIGNATURE_LENGTH) return undefined;
  try {
    const bytes = base58.decode(signature.slice(header.length), BLOCKS);
    return bytes.length === SIGNATURE_BYTES ? { v2: header === SIGNATURE_V2, bytes } : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Refuses text that is no Monero message signature.
 * @param signature - Signature text
 * @throws {TypeError} Unless it is SigV1 or SigV2 and 64 bytes in block base58
 */
export function assertSignature(signature: string): void {
  if (parse(signature) !== undefined) return;
  throw new TypeError(
    "Monero signature must start with SigV2 or SigV1, then 88 characters of base58",
  );
}

/**
 * Refuses a name that is neither key of an address.
 * @param signingKey - Option value
 * @throws {RangeError} Unless it is spend or view
 */
function assertSigningKey(signingKey: SigningKey): void {
  if (Object.hasOwn(SIGNING_MODES, signingKey)) return;
  throw new RangeError(
    `A Monero message is signed by the spend or the view key, not ${JSON.stringify(signingKey)}`,
  );
}

/**
 * Signs a message like `monero-wallet-cli sign`: SigV2 for the standard address or a subaddress.
 * @param message - Text or bytes
 * @param options - The private spend key as raw bytes, which key signs, and the subaddress
 * @returns {string} `SigV2` and 88 characters of base58; it draws a nonce, so it differs every time
 * @throws {TypeError} When the private key is not bytes
 * @throws {RangeError} When the key is not 32 bytes or reduces to zero, `signingKey` names neither
 * key, or an index falls outside 0 to 2^32 - 1
 */
export function sign(message: Message, options: SignOptions): string {
  const privateKey = readPrivateKey(options, "sign(message, { privateKey })");
  const { signingKey = "spend", account = 0, addressIndex = 0 } = options;
  assertSigningKey(signingKey);
  const [spend, view] = addressSecrets(spendScalar(privateKey), account, addressIndex);
  const keys = { spend: timesG(spend), view: timesG(view) };
  const hash = messageHash(messageBytes(message), keys, SIGNING_MODES[signingKey]);
  const signature = schnorrSign(hash, signingKey === "view" ? view : spend);
  return SIGNATURE_V2 + base58.encode(signature, BLOCKS);
}

/**
 * Checks a SigV2 or SigV1 signature like `monero-wallet-cli verify`, which prints the key that made
 * it. Here the caller names that key, since the view key alone spends nothing and others may hold it.
 * @param message - The signed message
 * @param options - The signature as the wallet printed it, the key that should have made it, and
 * whose: an address of any kind, or its public spend key and public view key as 64 bytes of hex
 * @returns {boolean} Whether they did; false for a signature that does not read
 * @throws {TypeError} When the options name no signature or not exactly one signer, or the view key
 * made the signature and nobody asked for it
 * @throws {RangeError} When the address or the public key does not read
 */
export function verify(message: Message, options: VerifyOptions): boolean {
  assertVerification(options, "verify(message, { signature, address })");
  const { signingKey } = options;
  if (signingKey !== undefined) assertSigningKey(signingKey);
  const keys =
    options.address === undefined
      ? splitKeys(readHex(options.publicKey) ?? new Uint8Array(0))
      : readAddress(options.address);
  const signature = parse(options.signature);
  const bytes = messageBytes(message);
  if (signature === undefined) return false;
  const signedBy = (name: SigningKey): boolean => {
    const hash = signature.v2 ? messageHash(bytes, keys, SIGNING_MODES[name]) : keccak256(bytes);
    return schnorrCheck(hash, keys[name], signature.bytes);
  };
  if (signedBy(signingKey ?? "spend")) return true;
  if (signingKey === undefined && signedBy("view")) {
    throw new TypeError(
      'The view key made this signature, and others may hold that key; pass signingKey "view" if it is enough',
    );
  }
  return false;
}
