/** XRP Ledger messages, what `sign` in ripple-keypairs signs, on either curve. */
export { hash, sign, verify } from "./core/xrpl.ts";
export type { Scheme, SignOptions } from "./core/xrpl.ts";
export type { Message } from "./core/message.ts";
export type { Signatory, Verification as VerifyOptions } from "./core/options.ts";
