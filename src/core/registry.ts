import { builtins } from "../formats/index.ts";
import type { FormatConstructor, Signable, SignatureFormat } from "./format.ts";

let classes: Map<string, FormatConstructor> | undefined;
const instances = new Map<string, SignatureFormat>();

/**
 * The class map, seeded with the built-ins on first use, so importing the package mutates no
 * shared state.
 * @returns {Map<string, FormatConstructor>} Registered classes by key
 */
function registry(): Map<string, FormatConstructor> {
  classes ??= new Map(builtins.map((FormatClass) => [FormatClass.key, FormatClass] as const));
  return classes;
}

/**
 * Registers a format class under its `key`, replacing any format with the same key.
 * @param FormatClass - The class, with a static `key` and the `chains` it signs for
 */
export function register(FormatClass: FormatConstructor): void {
  registry().set(FormatClass.key, FormatClass);
  instances.delete(FormatClass.key);
}

/**
 * Creates a format by exact key, cached per key.
 * @param name - Registry key, such as `eip191`
 * @returns {SignatureFormat} The cached instance
 * @throws {RangeError} When no format has the key
 */
export function create(name: string): SignatureFormat {
  const cached = instances.get(name);
  if (cached) return cached;
  const FormatClass = registry().get(name);
  if (!FormatClass) {
    throw new RangeError(
      `Unknown format ${JSON.stringify(name)}. Supported: ${formats().join(", ")}`,
    );
  }
  const format = new FormatClass();
  instances.set(name, format);
  return format;
}

/**
 * Lists the registered format keys: the built-ins in resolution order, then registrations.
 * @returns {string[]} Registered keys
 */
export function formats(): string[] {
  return [...registry().keys()];
}

/**
 * Checks whether a format is registered.
 * @param name - Registry key
 * @returns {boolean} Whether the key is registered
 */
export function has(name: string): boolean {
  return registry().has(name);
}

/**
 * Lists the chains some registered format signs for.
 * @returns {string[]} Chain names in alphabetical order
 */
export function chains(): string[] {
  const names = [...registry().values()].flatMap((FormatClass) => FormatClass.chains);
  return [...new Set(names)].toSorted();
}

/** What is known about a message before its format is. */
export interface FormatQuery {
  readonly chain: string;
  readonly message: Signable;
  /** Left out when there is nothing to verify yet. */
  readonly signature?: string;
}

/**
 * Picks the format a message on a chain is signed in. Typed data goes to EIP-712, and on Bitcoin
 * the signature itself tells BIP322 from `signmessage`.
 * @param query - The chain, the message and the signature when there is one
 * @returns {SignatureFormat} The first format that fits, or the chain's own when the signature
 * reads in none, so its error says what is wrong
 * @throws {RangeError} When no format signs for the chain
 * @throws {TypeError} When the chain signs no such input
 */
export function resolve(query: Readonly<FormatQuery>): SignatureFormat {
  const { chain, message, signature } = query;
  const onChain = [...registry().values()]
    .filter((FormatClass) => FormatClass.chains.includes(chain))
    .map((FormatClass) => create(FormatClass.key));
  if (onChain.length === 0) {
    throw new RangeError(
      `Unknown chain ${JSON.stringify(chain)}. Supported: ${chains().join(", ")}`,
    );
  }
  const candidates = onChain.filter((format) => format.signs(message));
  const [first] = candidates;
  if (first === undefined) {
    const isMessage = typeof message === "string" || message instanceof Uint8Array;
    throw new TypeError(`${chain} signs no ${isMessage ? "text or bytes" : "typed data"}`);
  }
  if (signature === undefined) return first;
  return candidates.find((format) => format.reads(signature, chain)) ?? first;
}
