/** A message the way wallets take it: text, signed as its UTF-8 bytes, or the bytes themselves. */
export type Message = string | Uint8Array;

/**
 * Writes text as UTF-8. Half a surrogate pair has no UTF-8, and `TextEncoder` turns each into the
 * same U+FFFD, so two different texts would share one signature.
 * @param text - Any string
 * @param name - What the text is, for the error
 * @returns {Uint8Array} Its UTF-8 bytes
 * @throws {TypeError} When a surrogate stands alone
 */
export function utf8(text: string, name: string): Uint8Array {
  if (text.isWellFormed()) return new TextEncoder().encode(text);
  throw new TypeError(`${name} has half of a surrogate pair, which UTF-8 can't write`);
}

/**
 * Reads a message into the bytes every format frames.
 * @param message - Text or bytes
 * @returns {Uint8Array} UTF-8 of text, or the bytes as given
 * @throws {TypeError} For anything else, so a forgotten argument never signs as an empty message
 */
export function messageBytes(message: Message): Uint8Array {
  if (typeof message === "string") return utf8(message, "The message");
  if (message instanceof Uint8Array) return message;
  throw new TypeError("A message is a string or bytes");
}
