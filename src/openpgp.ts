/** OpenPGP by RFC 9580: read certificates and cleartext signed messages, and verify the latter. */
export { inspect, verify } from "./core/openpgp/index.ts";
export type {
  OpenPGPIdentity,
  OpenPGPInspection,
  OpenPGPKey,
  OpenPGPKeyFlag,
  OpenPGPKeyInspection,
  OpenPGPMessageInspection,
  OpenPGPSignatureInfo,
  OpenPGPState,
  OpenPGPSubkey,
  OpenPGPVerification,
  OpenPGPVerifyOptions,
} from "./core/openpgp/index.ts";
