import { assertKeyForm } from "../core/bitcoin-address.ts";
import { assertSignature, sign, verify, type BIP322SignOptions } from "../core/bip322/index.ts";
import { publicKeyOf } from "../core/ecdsa.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import type { Verification } from "../core/options.ts";

/** Bitcoin's generic signed messages, the ones Taproot addresses need. */
export class Bip322 extends SignatureFormat {
  static readonly key = "bip322";
  static readonly chains: readonly string[] = ["bitcoin"];
  protected readonly about = {
    label: "BIP322",
    recoverable: false,
    signOptions: ["addressType", "compressed"],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    assertSignature(signature);
  }

  /**
   * Whether text is meant as a BIP322 signature. The prefix claims it even when the rest is cut
   * short, so the error names what broke instead of asking for another format.
   * @param signature - Signature text
   * @returns {boolean} True behind a prefix, and for a bare witness stack
   */
  override reads(signature: string): boolean {
    return /^(?:smp|ful|pof)/u.test(signature) || super.reads(signature);
  }

  protected publicKeyWith(options: BIP322SignOptions): string {
    const { privateKey, addressType, compressed = true } = options;
    assertKeyForm(addressType, compressed);
    return publicKeyOf(privateKey, { compressed }).toHex();
  }

  protected signWith(message: Message, options: BIP322SignOptions): string {
    return sign(message, options);
  }

  /**
   * Checks a signature, where yes or no is all the interface has room for.
   * @param message - The signed message
   * @param options - The signature and the address
   * @returns {boolean} Whether the address signed it
   * @throws {TypeError} With a public key, or when the verdict is inconclusive or holds only from
   * some time on
   */
  protected verifyWith(message: Message, options: Verification): boolean {
    if (options.address === undefined) {
      throw new TypeError("BIP322 signs for an address, so pass address, not publicKey");
    }
    const { state, reason, lockTime = 0, sequence = 0 } = verify(message, options);
    if (state === "invalid") return false;
    if (state === "inconclusive") {
      throw new TypeError(`BIP322 can't settle this one here: ${reason}`);
    }
    if (lockTime === 0 && sequence === 0) return true;
    throw new TypeError(
      `This BIP322 signature holds only from lock time ${lockTime} and sequence ${sequence}, more than a yes or a no can say; the BIP322 verifier gives the whole verdict`,
    );
  }
}
