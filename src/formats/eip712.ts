import { publicKeyOf } from "../core/ecdsa.ts";
import { recover, sign, verify } from "../core/eip712.ts";
import {
  SignatureFormat,
  type RecoverOptions,
  type Signable,
  type SignOptions,
  type VerifyOptions,
} from "../core/format.ts";
import { parseRecoverable, type Signer } from "../core/recoverable.ts";
import type { TypedData } from "../core/typed-data.ts";

/** Typed data, what `eth_signTypedData_v4` signs, TIP-712 on TRON included. */
export class Eip712 extends SignatureFormat {
  static readonly key = "eip712";
  static readonly chains: readonly string[] = ["ethereum", "base", "tron"];
  protected readonly about = {
    label: "EIP-712",
    recoverable: true,
    signOptions: [],
    verifyOptions: [],
  } as const;

  assertSignature(signature: string): void {
    parseRecoverable(signature);
  }

  override signs(message: Signable): boolean {
    return !super.signs(message);
  }

  protected publicKeyWith(options: SignOptions): string {
    return publicKeyOf(options.privateKey, { compressed: false }).toHex();
  }

  protected signWith(typedData: Readonly<TypedData>, options: SignOptions): string {
    return sign(typedData, { ...options, chain: dialectOf(options.chain) });
  }

  protected verifyWith(typedData: Readonly<TypedData>, options: VerifyOptions): boolean {
    return verify(typedData, { ...options, chain: dialectOf(options.chain) });
  }

  protected override recoverWith(typedData: Readonly<TypedData>, options: RecoverOptions): Signer {
    const { signature, chain } = options;
    return recover(typedData, { signature, chain: dialectOf(chain) });
  }
}

/**
 * Tells whose rules a chain follows, EIP-712 or TIP-712.
 * @param chain - Chain of the format, if the caller named one
 * @returns {"ethereum" | "tron" | undefined} One of the two, undefined for no chain
 */
function dialectOf(chain: string | undefined): "ethereum" | "tron" | undefined {
  if (chain === undefined) return undefined;
  return chain === "tron" ? "tron" : "ethereum";
}
