/** Messages signed by `monero-wallet-cli sign`: SigV2, and SigV1 from older wallets. */
export { sign, verify } from "./core/monero.ts";
export type { SigningKey, SignOptions, VerifyOptions } from "./core/monero.ts";
export type { Message } from "./core/message.ts";
export type { Signatory, Verification } from "./core/options.ts";
