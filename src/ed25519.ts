/** Ed25519 over the bare message bytes: Solana, Aptos, Cardano, NEAR and TON keys. */
export { sign, verify } from "./core/raw-ed25519.ts";
export type { Chain, SignOptions, VerifyOptions } from "./core/raw-ed25519.ts";
export type { Message } from "./core/message.ts";
