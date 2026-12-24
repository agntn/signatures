/** Typed data, what `eth_signTypedData_v4` signs on EVM chains and TIP-712 on TRON. */
export { recover, sign, verify } from "./core/eip712.ts";
export type { VerifyOptions } from "./core/eip712.ts";
export { hashTypedData as hash } from "./core/typed-data.ts";
export type { Signatory, Verification } from "./core/options.ts";
export type { SignOptions } from "./core/personal.ts";
export type { EcrecoverOptions as RecoverOptions, Signer } from "./core/recoverable.ts";
export type { TypedData, TypedDataField } from "./core/typed-data.ts";
