/**
 * What an ECDSA signature gives away below any message format: its signer through `ecrecover`, and
 * the private key itself once the nonce repeats or leaks.
 */
export { recoverKnownNonce, recoverReusedNonce } from "./core/nonce.ts";
export type {
  KnownNonceKey,
  KnownNonceOptions,
  NonceRecoveryOptions,
  NonceSignature,
  NonceSignaturePair,
  RecoveredNonceKey,
} from "./core/nonce.ts";
export { ecrecover } from "./core/recoverable.ts";
export type { EcrecoverOptions, Signer } from "./core/recoverable.ts";
