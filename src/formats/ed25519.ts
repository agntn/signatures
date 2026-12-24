import { ed25519PublicKey } from "../core/ed25519.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import {
  assertSignature,
  sign,
  verify,
  type SignOptions,
  type VerifyOptions,
} from "../core/raw-ed25519.ts";

/** Ed25519 over the bare message, where a chain settled on nothing more. */
export class Ed25519 extends SignatureFormat {
  static readonly key = "ed25519";
  static readonly chains: readonly string[] = ["aptos", "cardano", "near", "solana", "ton"];
  protected readonly about = {
    label: "Raw Ed25519",
    recoverable: false,
    signOptions: [],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    assertSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    return ed25519PublicKey(options.privateKey).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: VerifyOptions): boolean {
    return verify(message, options);
  }
}
