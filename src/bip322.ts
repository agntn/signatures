/** BIP322 generic signed messages: any Bitcoin address, Taproot and SegWit included. */
export { sign, verify } from "./core/bip322/index.ts";
export type {
  BIP322Format,
  BIP322SignOptions,
  BIP322SigningType,
  BIP322State,
  BIP322Verification,
  BIP322VerifyOptions,
} from "./core/bip322/index.ts";
export type { Message } from "./core/message.ts";
