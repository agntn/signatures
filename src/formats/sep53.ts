import { ed25519PublicKey } from "../core/ed25519.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import type { Verification } from "../core/options.ts";
import { sign, verify, type SignOptions } from "../core/sep53.ts";
import { assertBareSignature } from "../core/text.ts";

/** Stellar messages, what `Keypair.signMessage` in the Stellar SDK signs. */
export class Sep53 extends SignatureFormat {
  static readonly key = "sep53";
  static readonly chains: readonly string[] = ["stellar"];
  protected readonly about = {
    label: "SEP-53",
    recoverable: false,
    signOptions: [],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    assertBareSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    return ed25519PublicKey(options.privateKey).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: Verification): boolean {
    return verify(message, options);
  }
}
