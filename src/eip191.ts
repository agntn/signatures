/** `personal_sign` on Ethereum and every other EVM chain: EIP-191, version 0x45. */
export { hash, recover, sign, verify } from "./core/eip191.ts";
export type { Message } from "./core/message.ts";
export type { Signatory, Verification as VerifyOptions } from "./core/options.ts";
export type { RecoverOptions, SignOptions } from "./core/personal.ts";
export type { Signer } from "./core/recoverable.ts";
