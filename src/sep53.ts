/** Stellar messages: SEP-53, what `Keypair.signMessage` in the Stellar SDK signs. */
export { hash, sign, verify } from "./core/sep53.ts";
export type { SignOptions } from "./core/sep53.ts";
export type { Message } from "./core/message.ts";
export type { Signatory, Verification as VerifyOptions } from "./core/options.ts";
