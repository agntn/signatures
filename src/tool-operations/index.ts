/**
 * Tool executors behind the definitions in `tools.ts`, loaded on the first call.
 *
 * Each one returns the text a caller reads plus the structured details the harnesses attach. An
 * MCP client sees only the text, so every fact a follow-up call needs is in it. Arguments may skip
 * a host's schema, so every executor checks its own.
 */

export { signBip322, verifyBip322 } from "./bip322.ts";
export type { Bip322SignatureDetails, Bip322VerificationDetails } from "./bip322.ts";
export { recoverSigner, signMessage, verifyMessage } from "./message.ts";
export type { SignatureDetails, SignerDetails, VerificationDetails } from "./message.ts";
export { inspectOpenpgp, verifyOpenpgp } from "./openpgp.ts";
export type { OpenpgpInspectionDetails, OpenpgpVerificationDetails } from "./openpgp.ts";
export type { ToolResult } from "./results.ts";
export { recoverKnownNonceKey, recoverReusedNonceKey } from "./secp256k1.ts";
export type { KnownNonceCandidate, KnownNonceDetails, ReusedNonceDetails } from "./secp256k1.ts";
