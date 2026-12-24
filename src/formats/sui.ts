import { publicKeyOf } from "../core/ecdsa.ts";
import { ed25519PublicKey } from "../core/ed25519.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import type { Verification } from "../core/options.ts";
import { assertSignature, readScheme, sign, verify, type SignOptions } from "../core/sui.ts";

/** Sui personal messages, serialized the way the Sui SDK does. */
export class Sui extends SignatureFormat {
  static readonly key = "sui";
  static readonly chains: readonly string[] = ["sui"];
  protected readonly about = {
    label: "Sui personal message",
    recoverable: false,
    signOptions: ["scheme"],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    assertSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    const { privateKey, scheme } = options;
    return (
      readScheme(scheme) === "secp256k1" ? publicKeyOf(privateKey) : ed25519PublicKey(privateKey)
    ).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: Verification): boolean {
    return verify(message, options);
  }
}
