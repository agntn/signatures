/** Bitcoin Core's `signmessage` and its forks, with the header bytes BIP137 added for SegWit. */
export { hash, recover, sign, verify } from "./core/bip137.ts";
export type {
  AddressType,
  Chain,
  HashOptions,
  Message,
  Network,
  RecoverOptions,
  Signatory,
  Signer,
  SignOptions,
  VerifyOptions,
} from "./core/bip137.ts";
