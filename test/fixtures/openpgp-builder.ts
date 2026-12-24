import { power } from "@agntn/curves";
import { base64 } from "@agntn/encodings/base64";
import { sha1 } from "@agntn/hashes/sha1";
import { sha256 } from "@agntn/hashes/sha2";
import { bytesToNumberBE, numberToBytesBE } from "../../src/core/bytes.ts";
import { ed25519PublicKey, signEd25519 } from "../../src/core/ed25519.ts";
import rsa from "./openpgp-rsa.json" with { type: "json" };

/*
 * Writes OpenPGP packets byte by byte with throwaway keys, for shapes no tool makes: damaged
 * copies, odd orders, subpackets with no body.
 */

type Bytes = ArrayLike<number>;

/* A version 4 key and what it needs to sign. */
export interface BuiltKey {
  readonly algorithm: number;
  readonly body: Uint8Array;
  readonly fingerprint: Uint8Array;
  /* The signature value over a digest, MPIs and all. */
  readonly sign: (digest: Uint8Array, hashId: number) => Uint8Array;
}

/* A signature packet to write. */
export interface SignatureShape {
  readonly type: number;
  /* Seconds since 1970. */
  readonly created: number;
  /* What gets signed, framed already. */
  readonly data: Uint8Array;
  /* 8 for SHA-256 when left out, 2 for SHA-1. */
  readonly hashId?: 2 | 8;
  /* More hashed subpackets, from `subpacket`. */
  readonly hashed?: readonly Uint8Array[];
}

/* The two hashes in use, with the DER prefix PKCS #1 v1.5 puts in front. */
const HASHES = {
  2: { digest: sha1, prefix: Uint8Array.fromHex("3021300906052b0e03021a05000414") },
  8: { digest: sha256, prefix: Uint8Array.fromHex("3031300d060960864801650304020105000420") },
} as const;

const text = (value: string): Uint8Array => new TextEncoder().encode(value);

/* Joins bytes and single numbers. */
export function join(...parts: readonly (Bytes | number)[]): Uint8Array {
  return Uint8Array.from(
    parts.flatMap((part) => (typeof part === "number" ? [part] : Array.from(part))),
  );
}

/* A number as big endian bytes. */
export function uint(value: number, width: number): number[] {
  return Array.from({ length: width }, (_, index) => (value >>> (8 * (width - 1 - index))) & 0xff);
}

/* Writes a number as an MPI: its length in bits, then its bytes. */
function mpi(value: bigint): Uint8Array {
  const bits = value.toString(2).length;
  return join(uint(bits, 2), numberToBytesBE(value, Math.ceil(bits / 8)));
}

/* Frames a version 4 key body the way signatures hash it. */
function frameKey(body: Uint8Array): Uint8Array {
  return join(0x99, uint(body.length, 2), body);
}

/* An EdDSALegacy key over Ed25519 from a seed of one repeated byte. */
export function edKey(fill: number, created: number): BuiltKey {
  const seed = new Uint8Array(32).fill(fill);
  const oid = Uint8Array.fromHex("092b06010401da470f01");
  const point = bytesToNumberBE(join(0x40, ed25519PublicKey(seed)));
  const body = join(4, uint(created, 4), 22, oid, mpi(point));
  const sign = (digest: Uint8Array): Uint8Array => {
    const signature = signEd25519(digest, seed);
    return join(
      mpi(bytesToNumberBE(signature.subarray(0, 32))),
      mpi(bytesToNumberBE(signature.subarray(32))),
    );
  };
  return { algorithm: 22, body, fingerprint: sha1(frameKey(body)), sign };
}

/* The RSA 2048 key of the fixture, which signs over any hash. */
export function rsaKey(created: number): BuiltKey {
  const [n, d] = [BigInt(`0x${rsa.n}`), BigInt(`0x${rsa.d}`)];
  const body = join(4, uint(created, 4), 1, mpi(n), mpi(65_537n));
  const sign = (digest: Uint8Array, hashId: number): Uint8Array => {
    const { prefix } = hashId === 2 ? HASHES[2] : HASHES[8];
    const info = join(prefix, digest);
    const padding = new Uint8Array(256 - 3 - info.length).fill(0xff);
    const encoded = join(0, 1, padding, 0, info);
    return mpi(power(bytesToNumberBE(encoded), d, { modulus: n }));
  };
  return { algorithm: 1, body, fingerprint: sha1(frameKey(body)), sign };
}

/* What a direct key signature or a key revocation signs. */
export function directData(key: BuiltKey): Uint8Array {
  return frameKey(key.body);
}

/* What a certification signs: the key, then the user ID or the User Attribute. */
export function certificationData(key: BuiltKey, id: Uint8Array, mark = 0xb4): Uint8Array {
  return join(frameKey(key.body), mark, uint(id.length, 4), id);
}

/* What a subkey binding and its back signature sign. */
export function bindingData(primary: BuiltKey, subkey: BuiltKey): Uint8Array {
  return join(frameKey(primary.body), frameKey(subkey.body));
}

/* A subpacket behind a five-byte length, which any body fits. */
export function subpacket(type: number, body: Bytes): Uint8Array {
  return join(0xff, uint(body.length + 1, 4), type, body);
}

/* The body of a version 4 signature by a key. */
export function signatureBody(key: BuiltKey, shape: SignatureShape): Uint8Array {
  const { type, created, data, hashId = 8, hashed = [] } = shape;
  const area = join(
    subpacket(2, uint(created, 4)),
    subpacket(33, join(4, key.fingerprint)),
    ...hashed,
  );
  const hashedBody = join(4, type, key.algorithm, hashId, uint(area.length, 2), area);
  const trailer = join(4, 0xff, uint(hashedBody.length, 4));
  const digest = HASHES[hashId].digest(join(data, hashedBody, trailer));
  return join(hashedBody, uint(0, 2), digest.subarray(0, 2), key.sign(digest, hashId));
}

/* A packet behind a five-byte length. */
export function packet(tag: number, body: Bytes): Uint8Array {
  return join(0xc0 | tag, 0xff, uint(body.length, 4), body);
}

/* A user ID and the self-signature that certifies it. */
export function userId(
  key: BuiltKey,
  name: string,
  shape: Pick<SignatureShape, "created" | "hashed" | "hashId">,
): Uint8Array {
  const data = certificationData(key, text(name));
  return join(
    packet(13, text(name)),
    packet(2, signatureBody(key, { type: 0x13, data, ...shape })),
  );
}

/* Armors packets under a label. */
function armored(label: string, packets: readonly Uint8Array[]): string {
  const lines = base64.encode(join(...packets)).match(/.{1,64}/gu) ?? [];
  return [`-----BEGIN PGP ${label}-----`, "", ...lines, `-----END PGP ${label}-----`, ""].join(
    "\n",
  );
}

/* Armors a public key block: the key, then whatever packets follow it. */
export function keyBlock(primary: BuiltKey, rest: readonly Uint8Array[]): string {
  return armored("PUBLIC KEY BLOCK", [packet(6, primary.body), ...rest]);
}

/* A cleartext message, signed once at every time given. */
export function signedMessage(message: string, key: BuiltKey, times: readonly number[]): string {
  const data = text(message);
  const block = armored(
    "SIGNATURE",
    times.map((created) => packet(2, signatureBody(key, { type: 0x01, created, data }))),
  );
  return `-----BEGIN PGP SIGNED MESSAGE-----\n\n${message}\n${block}`;
}
