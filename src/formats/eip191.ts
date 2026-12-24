import { publicKeyOf } from "../core/ecdsa.ts";
import { recover, sign, verify } from "../core/eip191.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import type { Verification } from "../core/options.ts";
import type { RecoverOptions, SignOptions } from "../core/personal.ts";
import { parseRecoverable, type Signer } from "../core/recoverable.ts";

/** `personal_sign` on Ethereum and every other EVM chain. */
export class Eip191 extends SignatureFormat {
  static readonly key = "eip191";
  static readonly chains: readonly string[] = ["ethereum", "base"];
  protected readonly about = {
    label: "EIP-191",
    recoverable: true,
    signOptions: [],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    parseRecoverable(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    return publicKeyOf(options.privateKey, { compressed: false }).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: Verification): boolean {
    return verify(message, options);
  }

  protected override recoverWith(message: Message, options: RecoverOptions): Signer {
    return recover(message, options);
  }
}
