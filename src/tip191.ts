/** Messages signed by TronLink and TronWeb: TIP-191, EIP-191 under TRON's preamble. */
export { hash, recover, sign, verify } from "./core/tip191.ts";
export type { Message } from "./core/message.ts";
export type { Signatory, Verification as VerifyOptions } from "./core/options.ts";
export type { RecoverOptions, SignOptions } from "./core/personal.ts";
export type { Signer } from "./core/recoverable.ts";
