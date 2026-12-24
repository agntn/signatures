/** Who should have signed: a public key, or the address it holds. One of the two. */
export type Signatory =
  | { readonly publicKey: string; readonly address?: undefined }
  | { readonly address: string; readonly publicKey?: undefined };

/** What every `verify` takes: the signature and who should have made it. */
export type Verification = Signatory & { readonly signature: string };

/**
 * Whether a value reads as options, not as the text, array or bytes a positional call passes.
 * @param options - The caller's options
 * @returns {boolean} True for a plain object
 */
function isOptions(options: unknown): options is Readonly<Record<string, unknown>> {
  if (typeof options !== "object" || options === null) return false;
  return !Array.isArray(options) && !ArrayBuffer.isView(options);
}

/**
 * Refuses what a positional JS call passes as options, so it throws instead of running on defaults.
 * @param options - The caller's options
 * @param usage - The call as it should look, for the error
 * @throws {TypeError} When the options are neither left out nor an object
 */
export function assertOptions(options: unknown, usage: string): void {
  if (options === undefined || isOptions(options)) return;
  throw new TypeError(`Pass the options as an object: ${usage}`);
}

/**
 * Reads the private key, which every format takes as raw bytes.
 * @param options - The caller's options
 * @param usage - The call as it should look, for the error
 * @returns {Uint8Array} The key bytes, not checked against any curve yet
 * @throws {TypeError} When the key is missing or still text
 */
export function readPrivateKey(options: unknown, usage: string): Uint8Array {
  const key = isOptions(options) ? options["privateKey"] : undefined;
  if (key instanceof Uint8Array) return key;
  if (typeof key === "string") {
    throw new TypeError("privateKey takes raw bytes; from hex that is Uint8Array.fromHex(key)");
  }
  throw new TypeError(`Pass the private key as bytes in the options: ${usage}`);
}

/**
 * Reads the signature text.
 * @param options - The caller's options
 * @param usage - The call as it should look, for the error
 * @returns {string} The signature, not parsed yet
 * @throws {TypeError} When the signature is missing or no string
 */
export function readSignature(options: unknown, usage: string): string {
  const signature = isOptions(options) ? options["signature"] : undefined;
  if (typeof signature === "string") return signature;
  throw new TypeError(`Pass the signature as a string in the options: ${usage}`);
}

/**
 * Refuses verify options without a signature, or without exactly one way to name the signer.
 * @param options - The caller's options
 * @param usage - The call as it should look, for the error
 * @throws {TypeError} When the signature or the signer is missing, or both signers are given
 */
export function assertVerification(
  options: unknown,
  usage: string,
): asserts options is Verification {
  readSignature(options, usage);
  const { publicKey, address } = options as Readonly<Record<string, unknown>>;
  if ((publicKey === undefined) === (address === undefined)) {
    throw new TypeError(`Name the signer by publicKey or by address, one of the two: ${usage}`);
  }
  if (typeof (publicKey ?? address) !== "string") {
    throw new TypeError("publicKey and address are strings");
  }
}
