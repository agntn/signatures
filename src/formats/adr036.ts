import { readScheme, sign, verify, type SignOptions, type VerifyOptions } from "../core/adr036.ts";
import { publicKeyOf } from "../core/ecdsa.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import { assertBareSignature } from "../core/text.ts";

/** Arbitrary messages on Cosmos SDK chains, what Keplr's `signArbitrary` signs. */
export class Adr036 extends SignatureFormat {
  static readonly key = "adr036";
  static readonly chains: readonly string[] = ["cosmos"];
  protected readonly about = {
    label: "ADR-036",
    recoverable: false,
    signOptions: ["prefix", "scheme"],
    verifyOptions: ["prefix"],
  } as const;

  assertSignature(signature: string): void {
    assertBareSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    readScheme(options.scheme);
    return publicKeyOf(options.privateKey).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: VerifyOptions): boolean {
    return verify(message, options);
  }
}
