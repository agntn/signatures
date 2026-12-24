import { ed25519PublicKey } from "../core/ed25519.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import {
  assertSignature,
  readScheme,
  sign,
  verify,
  type SignOptions,
  type VerifyOptions,
} from "../core/polkadot.ts";
import { sr25519PublicKey } from "../core/sr25519.ts";

/** Messages wrapped in `<Bytes>`, what the polkadot.js extension signs by `signRaw`. */
export class Polkadot extends SignatureFormat {
  static readonly key = "polkadot";
  static readonly chains: readonly string[] = ["polkadot"];
  protected readonly about = {
    label: "Polkadot signRaw",
    recoverable: false,
    signOptions: ["scheme"],
    verifyOptions: ["scheme"],
  } as const;

  assertSignature(signature: string): void {
    assertSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    const curve = readScheme(options.scheme) === "ed25519" ? ed25519PublicKey : sr25519PublicKey;
    return curve(options.privateKey).toHex();
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: VerifyOptions): boolean {
    return verify(message, options);
  }
}
