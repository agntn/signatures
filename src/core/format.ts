import type { KeyAddressType, Network } from "./bitcoin-address.ts";
import type { Message } from "./message.ts";
import { assertOptions, readPrivateKey, type Signatory } from "./options.ts";
import type { TypedData } from "./typed-data.ts";

/** What gets signed: a message, or typed data under EIP-712. */
export type Signable = Message | Readonly<TypedData>;

/** The key that signs, and what the format of the chain takes next to it. */
export interface SignOptions {
  /** Raw key bytes: 32 everywhere, or the 64-byte sr25519 secret on Polkadot. */
  readonly privateKey: Uint8Array;
  /** Chain the message is for, where one format serves many. */
  readonly chain?: string;
  /** Address type the signature speaks for, on Bitcoin and its forks. */
  readonly addressType?: string;
  /** Whether a legacy address hashes the compressed key, on Bitcoin and its forks. */
  readonly compressed?: boolean;
  /** Curve of the key, on Polkadot, Sui and the XRP Ledger. */
  readonly scheme?: string;
  /** Bech32 prefix of a Cosmos SDK chain. */
  readonly prefix?: string;
  /** `spend` or `view`, on Monero. */
  readonly signingKey?: string;
  /** Account of a Monero subaddress. */
  readonly account?: number;
  /** Index of a Monero subaddress in its account. */
  readonly addressIndex?: number;
}

/** The signature, who should have made it, and what the format of the chain takes next to them. */
export type VerifyOptions = Signatory & {
  readonly signature: string;
  /** Chain the message is for, where one format serves many. */
  readonly chain?: string;
  /** Curve of the key, on Polkadot. */
  readonly scheme?: string;
  /** Bech32 prefix a Cosmos public key signed under. */
  readonly prefix?: string;
  /** `spend` or `view`, on Monero. */
  readonly signingKey?: string;
};

/** The signature to recover its signer from, and whose address to answer in. */
export interface RecoverOptions {
  readonly signature: string;
  /** Chain the message is for, where one format serves many. */
  readonly chain?: string;
  /** Network of the address in the answer, on Bitcoin and its forks. */
  readonly network?: Network;
}

/** Who a signature comes from. */
export interface RecoveredSigner {
  /** SEC1 hex. */
  readonly publicKey: string;
  readonly address: string;
  /** Address type a BIP137 header names. */
  readonly addressType?: KeyAddressType;
}

/** What a class says about its format. */
export interface FormatAbout {
  /** Name people know the format by. */
  readonly label: string;
  /** Whether a signature gives its signer back, so `recover` works. */
  readonly recoverable: boolean;
  /** Settings `sign` reads besides the key and the chain. */
  readonly signOptions: readonly string[];
  /** Settings `verify` reads besides the signature, the signer and the chain. */
  readonly verifyOptions: readonly string[];
  /** Settings `recover` reads besides the signature and the chain. */
  readonly recoverOptions?: readonly string[];
}

/** What a format is called, where it is used and what it takes. */
export interface FormatInfo extends FormatAbout {
  /** Registry key, such as `bip137`. */
  readonly name: string;
  /** Chains whose wallets sign this way. */
  readonly chains: readonly string[];
}

/** A class `register` takes. */
export interface FormatConstructor {
  new (): SignatureFormat;
  /** Registry key, such as `bip137`. */
  readonly key: string;
  /** Chains whose wallets sign this way. */
  readonly chains: readonly string[];
}

const SIGN_OPTIONS = ["privateKey", "chain"];
const VERIFY_OPTIONS = ["signature", "publicKey", "address", "chain"];
const RECOVER_OPTIONS = ["signature", "chain"];

/** One message format behind one interface, whatever its wallets call it. */
export abstract class SignatureFormat {
  protected abstract readonly about: FormatAbout;

  protected abstract signWith(message: Signable, options: SignOptions): string;
  protected abstract verifyWith(message: Signable, options: VerifyOptions): boolean;
  protected abstract publicKeyWith(options: SignOptions): string;

  /**
   * Refuses text that is no signature in this format, naming what is wrong with it.
   * @param signature - Signature text
   * @param chain - Chain it is for, where that changes the shape
   * @throws {TypeError} When it does not read
   */
  abstract assertSignature(signature: string, chain?: string): void;

  /**
   * Tells what the format is called, where it is used and what it takes.
   * @returns {FormatInfo} Its description
   */
  info(): FormatInfo {
    const { key, chains } = this.constructor as FormatConstructor;
    return { name: key, chains, ...this.about };
  }

  /**
   * Whether the format signs this kind of input. Typed data is for EIP-712 alone.
   * @param message - What should be signed
   * @returns {boolean} True for text and bytes
   */
  signs(message: Signable): boolean {
    return typeof message === "string" || message instanceof Uint8Array;
  }

  /**
   * Whether text reads as a signature in this format, valid or not.
   * @param signature - Signature text
   * @param chain - Chain it is for, where that changes the shape
   * @returns {boolean} False when `assertSignature` refuses it
   */
  reads(signature: string, chain?: string): boolean {
    try {
      this.assertSignature(signature, chain);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * The public key `verify` takes for a private key.
   * @param options - What `sign` takes
   * @returns {string} Hex, in the form the chain writes keys
   * @throws {TypeError} When a setting is none of this format, or an option has the wrong type
   * @throws {RangeError} When a value is out of range, or the format isn't used on the chain
   */
  publicKey(options: SignOptions): string {
    this.#checkOptions(options, [...SIGN_OPTIONS, ...this.about.signOptions]);
    readPrivateKey(options, "publicKey({ privateKey })");
    return this.publicKeyWith(options);
  }

  /**
   * Signs a message.
   * @param message - Text, bytes, or typed data under EIP-712
   * @param options - The private key as raw bytes, and the settings `info` lists
   * @returns {string} The signature as wallets on the chain print it
   * @throws {TypeError} When a setting is none of this format, or an option has the wrong type
   * @throws {RangeError} When a value is out of range, or the format isn't used on the chain
   */
  sign(message: Signable, options: SignOptions): string {
    this.#checkOptions(options, [...SIGN_OPTIONS, ...this.about.signOptions]);
    return this.signWith(message, options);
  }

  /**
   * Checks a signature against the address or the public key of its signer.
   * @param message - The signed input
   * @param options - The signature, one signer, and the settings `info` lists
   * @returns {boolean} Whether they made it; false for a signature that does not read
   * @throws {TypeError} When a setting is none of this format, the signer is missing, or the answer
   * takes more than was given
   * @throws {RangeError} When the address or the key does not read, or the format isn't used on the
   * chain
   */
  verify(message: Signable, options: VerifyOptions): boolean {
    this.#checkOptions(options, [...VERIFY_OPTIONS, ...this.about.verifyOptions]);
    return this.verifyWith(message, options);
  }

  /**
   * Recovers who signed a message, where the signature tells.
   * @param message - The signed input
   * @param options - The signature, and whose address to answer in
   * @returns {RecoveredSigner} The key and its address. Any signature recovers some key
   * @throws {TypeError} When the format carries no way back to the key, or the signature is malformed
   * @throws {RangeError} When the signature recovers no key, or the format isn't used on the chain
   */
  recover(message: Signable, options: RecoverOptions): RecoveredSigner {
    if (!this.about.recoverable) {
      throw new TypeError(`${this.about.label} signatures don't give their signer back`);
    }
    this.#checkOptions(options, [...RECOVER_OPTIONS, ...(this.about.recoverOptions ?? [])]);
    return this.recoverWith(message, options);
  }

  /**
   * Recovers the signer. Only recoverable formats override it, `recover` stops the rest.
   * @param _message - The signed input
   * @param _options - The signature, and whose address to answer in
   */
  protected recoverWith(_message: Signable, _options: RecoverOptions): RecoveredSigner {
    throw new TypeError(`${this.about.label} says it is recoverable but has no recovery`);
  }

  /**
   * Refuses what the format would drop in silence: a setting it doesn't read, or a chain it isn't
   * used on.
   * @param options - The caller's options
   * @param known - Every name the operation reads
   * @throws {TypeError} When a name is unknown and its value isn't undefined
   * @throws {RangeError} When the chain signs some other way
   */
  #checkOptions(options: { readonly chain?: string }, known: readonly string[]): void {
    assertOptions(options, "an object of named options");
    const foreign = Object.entries(options ?? {}).find(
      ([name, value]) => value !== undefined && !known.includes(name),
    )?.[0];
    if (foreign !== undefined) {
      throw new TypeError(
        `${this.about.label} takes no ${JSON.stringify(foreign)} here, only ${known.join(", ")}`,
      );
    }
    const { label, chains } = this.info();
    const chain = options?.chain;
    if (chain === undefined || chains.includes(chain)) return;
    throw new RangeError(
      `${label} isn't how ${JSON.stringify(chain)} signs, only ${chains.join(", ")}`,
    );
  }
}
