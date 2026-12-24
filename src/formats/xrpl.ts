import { publicKeyOf } from "../core/ecdsa.ts";
import { ed25519PublicKey } from "../core/ed25519.ts";
import { SignatureFormat } from "../core/format.ts";
import type { Message } from "../core/message.ts";
import type { Verification } from "../core/options.ts";
import { assertSignature, readScheme, sign, verify, type SignOptions } from "../core/xrpl.ts";

/** XRP Ledger messages, what `sign` in ripple-keypairs signs. */
export class Xrpl extends SignatureFormat {
  static readonly key = "xrpl";
  static readonly chains: readonly string[] = ["xrpl"];
  protected readonly about = {
    label: "XRP Ledger message",
    recoverable: false,
    signOptions: ["scheme"],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    assertSignature(signature);
  }

  protected publicKeyWith(options: SignOptions): string {
    const { privateKey, scheme } = options;
    if (readScheme(scheme) === "secp256k1") return publicKeyOf(privateKey).toHex();
    return `ed${ed25519PublicKey(privateKey).toHex()}`;
  }

  protected signWith(message: Message, options: SignOptions): string {
    return sign(message, options);
  }

  protected verifyWith(message: Message, options: Verification): boolean {
    return verify(message, options);
  }
}
