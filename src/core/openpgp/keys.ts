import { sha1 } from "@agntn/hashes/sha1";
import { sha256 } from "@agntn/hashes/sha2";
import { concatBytes } from "../bytes.ts";
import { type KeyMaterial, readKeyMaterial } from "./algorithms.ts";
import {
  type Packet,
  type Reader,
  createReader,
  bigEndian,
  isIgnorable,
  readPackets,
} from "./packets.ts";
import { type Signature, tryReadSignature } from "./signatures.ts";

/** A version 4 or 6 public key or subkey packet, RFC 9580 §5.5.2. */
export interface PublicKey {
  readonly version: 4 | 6;
  /** Creation time in seconds since 1970. */
  readonly created: number;
  readonly algorithm: number;
  readonly body: Uint8Array;
  readonly material: KeyMaterial;
  readonly fingerprint: Uint8Array;
  readonly keyId: Uint8Array;
}

/** A user ID with the signatures that follow it. */
export interface UserId {
  readonly id: Uint8Array;
  readonly signatures: readonly Signature[];
}

/** A subkey with the signatures that follow it. */
export interface Subkey {
  readonly key: PublicKey;
  readonly signatures: readonly Signature[];
}

/** A subkey this module can't read, its version above all. */
export interface UnreadSubkey {
  /** Key version, which every signature of it repeats. */
  readonly version: number;
  readonly reason: string;
}

/** A Transferable Public Key, RFC 9580 §10.1, with the signatures each part carries. */
export interface Certificate {
  readonly primary: PublicKey;
  /** Direct key signatures and key revocations right after the primary key. */
  readonly direct: readonly Signature[];
  readonly userIds: readonly UserId[];
  /** User Attributes, a photo ID say, which certify the key the same way a user ID does. */
  readonly userAttributes: readonly UserId[];
  readonly subkeys: readonly Subkey[];
  /** What was left out of `subkeys`. */
  readonly unread: readonly UnreadSubkey[];
}

/** Packet tags of Secret Key and Secret Subkey. */
const SECRET_TAGS = new Set([5, 7]);

/** Trust and Marker packets, which carry nothing a verifier reads. */
const SKIPPED_TAGS = new Set([10, 12]);

/**
 * Frames a key body for hashing: 0x99 and a 2-byte length for version 4, 0x9B and 4 bytes for 6.
 * @param version - Key version
 * @param body - Key packet body
 * @returns {Uint8Array} The framed body
 */
function frameBody(version: 4 | 6, body: Uint8Array): Uint8Array {
  return version === 4
    ? concatBytes(Uint8Array.of(0x99), bigEndian(body.length, 2), body)
    : concatBytes(Uint8Array.of(0x9b), bigEndian(body.length, 4), body);
}

/**
 * Frames a key the way signatures over keys hash it, RFC 9580 §5.2.4.
 * @param key - The key
 * @returns {Uint8Array} The framed body
 */
export function frameKey(key: PublicKey): Uint8Array {
  return frameBody(key.version, key.body);
}

/**
 * Frames a user ID for a version 4 or 6 certification: 0xB4 and a 4-byte length.
 * @param id - User ID bytes
 * @returns {Uint8Array} The framed user ID
 */
export function frameUserId(id: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0xb4), bigEndian(id.length, 4), id);
}

/**
 * Frames a User Attribute for a certification: 0xD1 and a 4-byte length, RFC 9580 §5.2.4.
 * @param attribute - User Attribute packet body
 * @returns {Uint8Array} The framed attribute
 */
export function frameUserAttribute(attribute: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0xd1), bigEndian(attribute.length, 4), attribute);
}

/**
 * Reads the material field of a key body, length-prefixed in version 6.
 * @param reader - Reader past the algorithm byte
 * @param version - Key version
 * @returns {Uint8Array} Material bytes
 * @throws {TypeError} When a version 6 count disagrees with the packet
 */
function readMaterialBytes(reader: Reader, version: 4 | 6): Uint8Array {
  if (version === 4) return reader.rest();
  const material = reader.read(reader.uint(4));
  if (!reader.done()) throw new TypeError("OpenPGP version 6 key material count is wrong");
  return material;
}

/**
 * Reads a Public Key or Public Subkey packet body and computes its fingerprint, RFC 9580 §5.5.4.
 * @param body - Packet body
 * @returns {PublicKey} The key
 * @throws {RangeError} For a key version other than 4 or 6, or numbers past the size cap
 * @throws {TypeError} When the material is malformed, or a version 6 key uses a legacy algorithm
 */
export function readPublicKey(body: Uint8Array): PublicKey {
  const reader = createReader(body);
  const version = reader.byte();
  if (version !== 4 && version !== 6)
    throw new RangeError(`OpenPGP key version ${version} isn't supported`);
  const created = reader.uint(4);
  const algorithm = reader.byte();
  if (version === 6 && algorithm === 22) {
    throw new TypeError("OpenPGP version 6 keys must not use EdDSALegacy");
  }
  const material = readKeyMaterial(algorithm, readMaterialBytes(reader, version));
  const framed = frameBody(version, body);
  const fingerprint = version === 4 ? sha1(framed) : sha256(framed);
  const keyId = version === 4 ? fingerprint.slice(12) : fingerprint.slice(0, 8);
  return { version, created, algorithm, body, material, fingerprint, keyId };
}

/** Collects the parts of a key block as its packets arrive. */
class CertificateBuilder {
  readonly #direct: Signature[] = [];
  readonly #userIds: { id: Uint8Array; signatures: Signature[] }[] = [];
  readonly #userAttributes: { id: Uint8Array; signatures: Signature[] }[] = [];
  readonly #subkeys: { key: PublicKey; signatures: Signature[] }[] = [];
  readonly #unread: UnreadSubkey[] = [];
  #primary: PublicKey | undefined;
  #target: Signature[] = this.#direct;
  /** Signature packets seen since the last key or user ID, so copies cost one check. */
  #seen = new Set<string>();

  /**
   * Takes the next packet.
   * @param packet - One packet of the block
   * @throws {TypeError} For a secret key, a second key or a packet a key block can't hold
   */
  add(packet: Packet): void {
    if (SECRET_TAGS.has(packet.tag)) {
      throw new TypeError("This is a private key block. Pass the public key only");
    }
    if (SKIPPED_TAGS.has(packet.tag) || isIgnorable(packet.tag)) return;
    if (this.#primary === undefined) {
      if (packet.tag !== 6) throw new TypeError("OpenPGP key block must start with a public key");
      this.#primary = readPublicKey(packet.body);
      return;
    }
    if (packet.tag === 14) this.#addSubkey(packet.body, this.#primary);
    else this.#addPart(packet);
  }

  /**
   * Takes a subkey. One of an unknown version is no reason to refuse a message some other key
   * signed, so it only gets noted, and the signatures behind it go nowhere.
   * @param body - Packet body
   * @param primary - The primary key, whose version RFC 9580 §10.1 holds subkeys to
   * @throws {TypeError} When the subkey is malformed
   */
  #addSubkey(body: Uint8Array, primary: PublicKey): void {
    this.#startPart();
    try {
      const key = readPublicKey(body);
      if (key.version !== primary.version) {
        throw new RangeError(
          `An OpenPGP version ${primary.version} key can't hold a version ${key.version} subkey`,
        );
      }
      this.#subkeys.push({ key, signatures: this.#target });
    } catch (error) {
      if (!(error instanceof RangeError)) throw error;
      this.#unread.push({ version: body[0] ?? 0, reason: error.message });
    }
  }

  /**
   * Takes a packet after the primary key, subkeys aside.
   * @param packet - One packet of the block
   * @throws {TypeError} For a second primary key or an unknown packet
   */
  #addPart(packet: Packet): void {
    switch (packet.tag) {
      case 2:
        this.#addSignature(packet.body);
        return;
      case 13:
        this.#startPart();
        this.#userIds.push({ id: packet.body, signatures: this.#target });
        return;
      case 17:
        this.#startPart();
        this.#userAttributes.push({ id: packet.body, signatures: this.#target });
        return;
      case 6:
        throw new TypeError("OpenPGP key block holds more than one key. Pass one");
      default:
        throw new TypeError(`OpenPGP key block holds a packet of type ${packet.tag}`);
    }
  }

  /** Opens a new user ID, User Attribute or subkey, which the signatures behind it belong to. */
  #startPart(): void {
    this.#target = [];
    this.#seen = new Set();
  }

  /**
   * Takes a signature, unless it doesn't parse or the same packet came before it.
   * @param body - Packet body
   */
  #addSignature(body: Uint8Array): void {
    const id = body.toHex();
    if (this.#seen.has(id)) return;
    this.#seen.add(id);
    const signature = tryReadSignature(body);
    if (signature === undefined) return;
    /** A key revocation counts wherever it sits, as in GnuPG. */
    (signature.type === 0x20 ? this.#direct : this.#target).push(signature);
  }

  /**
   * The finished certificate.
   * @returns {Certificate} Primary key, user IDs and subkeys with their signatures
   * @throws {TypeError} When no packet came in
   */
  build(): Certificate {
    if (this.#primary === undefined) throw new TypeError("OpenPGP key block holds no key");
    return {
      primary: this.#primary,
      direct: this.#direct,
      userIds: this.#userIds,
      userAttributes: this.#userAttributes,
      subkeys: this.#subkeys,
      unread: this.#unread,
    };
  }
}

/**
 * Splits a dearmored key block into its key, user IDs and subkeys.
 * @param bytes - Dearmored packets
 * @returns {Certificate} The certificate, signatures not yet checked
 * @throws {TypeError} When the block is malformed, private or holds more than one key
 */
export function readCertificate(bytes: Uint8Array): Certificate {
  const builder = new CertificateBuilder();
  for (const packet of readPackets(bytes)) builder.add(packet);
  return builder.build();
}
