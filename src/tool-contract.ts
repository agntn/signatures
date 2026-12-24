/* What the schemas and the executors agree on. Imports nothing, so a listing loads no curve. */

/** Curves and key schemes `signatures_message_sign` takes as `scheme`. */
export const SCHEMES = ["ed25519", "ethsecp256k1", "secp256k1", "sr25519"] as const;

/** Address types a BIP137 header names. */
export const HEADER_ADDRESS_TYPES = ["legacy", "p2sh", "segwit"] as const;

/** Address types `signatures_bip322_sign` writes for. */
export const BIP322_ADDRESS_TYPES = ["legacy", "p2sh", "segwit", "taproot"] as const;

/** The two Monero keys `signatures_message_sign` signs with. */
export const MONERO_SIGNING_KEYS = ["spend", "view"] as const;

/** Largest Monero account or address index, a uint32 in wallet2. */
export const MAX_MONERO_SUBADDRESS_INDEX = 0xffffffff;

/** Networks a Bitcoin address gets written for. */
export const NETWORKS = ["mainnet", "testnet"] as const;

/** Signature schemes `signatures_secp256k1_nonce_recover` solves. */
export const NONCE_SIGNATURE_TYPES = ["ecdsa", "schnorr"] as const;

/** A 32-byte private key as hex, or the 64-byte sr25519 secret. */
export const PRIVATE_KEY_PATTERN = "^(?:0x)?(?:[0-9A-Fa-f]{64}){1,2}$";

/** A 32-byte private key as hex. */
export const SECP256K1_PRIVATE_KEY_PATTERN = "^(?:0x)?[0-9A-Fa-f]{64}$";

/** A 32-byte digest as hex. */
export const DIGEST_PATTERN = "^(?:0x)?[0-9A-Fa-f]{64}$";

/** r, s, z or a nonce as hex, up to 32 bytes. */
export const SCALAR_PATTERN = "^(?:0x)?[0-9A-Fa-f]{1,64}$";

/** A compressed or uncompressed SEC1 secp256k1 key. */
export const SEC1_KEY_PATTERN = "^(?:0x)?(?:0[23][0-9A-Fa-f]{64}|04[0-9A-Fa-f]{128})$";

/** A SEC1 key, or the 32-byte x alone that Schnorr signatures check against. */
export const NONCE_KEY_PATTERN = "^(?:0x)?(?:(?:0[23])?[0-9A-Fa-f]{64}|04[0-9A-Fa-f]{128})$";

/** A full OpenPGP fingerprint as hex, spaces allowed the way GnuPG groups it. */
export const FINGERPRINT_PATTERN = "^[0-9A-Fa-f ]+$";

/** Longest chain name a call may carry. */
export const MAX_CHAIN_LENGTH = 32;

/** Longest address: the bech32 limit the Cosmos SDK decodes under. */
export const MAX_ADDRESS_LENGTH = 1023;

/** Longest public key text, an uncompressed SEC1 key behind 0x. */
export const MAX_PUBLIC_KEY_LENGTH = 132;

/** Longest signature, room for a full BIP322 `to_sign` with large pushes. */
export const MAX_SIGNATURE_LENGTH = 8192;

/** Longest EIP-712 typed data JSON the recover tool hashes. */
export const MAX_TYPED_DATA_LENGTH = 16_384;

/** Longest armored key block or signed message the OpenPGP tools read. */
export const MAX_OPENPGP_LENGTH = 262_144;
