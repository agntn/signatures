import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import {
  addressPublicKey,
  assertSignature,
  sign,
  verify,
  type SignOptions,
  type VerifyOptions,
} from "../core/monero.ts";

/** Messages signed by `monero-wallet-cli sign`. */
export class Monero extends SignatureFormat {
  static readonly key = "monero";
  static readonly chains: readonly string[] = ["monero"];
  protected readonly about = {
    label: "Monero message",
    recoverable: false,
    signOptions: ["signingKey", "account", "addressIndex"],
    verifyOptions: ["signingKey"],
  } as const;

  assertSignature(signature: string): void {
    assertSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    return addressPublicKey(options).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: VerifyOptions): boolean {
    return verify(message, options);
  }
}
