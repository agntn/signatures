import {
  assertSignature,
  readKeyForm,
  recover,
  sign,
  verify,
  type RecoverOptions,
  type Signer,
  type SignOptions,
  type VerifyOptions,
} from "../core/bip137.ts";
import { BITCOIN_CHAINS } from "../core/bitcoin-address.ts";
import { publicKeyOf } from "../core/ecdsa.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";

/** What `signmessage` prints on Bitcoin and its forks. */
export class Bip137 extends SignatureFormat {
  static readonly key = "bip137";
  static readonly chains: readonly string[] = Object.keys(BITCOIN_CHAINS);
  protected readonly about = {
    label: "BIP137",
    recoverable: true,
    signOptions: ["addressType", "compressed"],
    verifyOptions: [],
    recoverOptions: ["network"],
  } as const;

  assertSignature(signature: string, chain?: string): void {
    assertSignature(signature, chain);
  }

  protected publicKeyWith(options: SignOptions): string {
    const { compressed } = readKeyForm(options);
    return publicKeyOf(options.privateKey, { compressed }).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: VerifyOptions): boolean {
    return verify(message, options);
  }

  protected override recoverWith(message: Message, options: RecoverOptions): Signer {
    return recover(message, options);
  }
}
