/*
 * Argument guards for hosts that call an executor without its schema. An error names the argument
 * and never repeats a value, since any of them may be a key.
 */

/**
 * Reads a required string.
 * @param value - Raw argument
 * @param name - Its name for the error
 * @returns {string} The text
 * @throws {TypeError} For anything but a string
 */
export function requiredString(value: unknown, name: string): string {
  if (typeof value === "string") return value;
  throw new TypeError(`${name} must be a string`);
}

/** A text argument: its name for the error and the most characters it takes. */
interface BoundedArgument {
  readonly name: string;
  readonly maximum: number;
}

/**
 * Reads a required string up to a length.
 * @param value - Raw argument
 * @param argument - Name and limit
 * @returns {string} The text
 * @throws {TypeError} For anything but a string
 * @throws {RangeError} Past the limit
 */
export function boundedString(value: unknown, argument: BoundedArgument): string {
  const text = requiredString(value, argument.name);
  if (text.length <= argument.maximum) return text;
  throw new RangeError(`${argument.name} must not exceed ${argument.maximum} characters`);
}

/**
 * Tells whether an optional argument was left out. OMP sends "" for text the model leaves alone.
 * @param value - Raw argument
 * @returns {boolean} True when it is missing or blank
 */
export function isUnset(value: unknown): boolean {
  return value === undefined || (typeof value === "string" && value.trim() === "");
}

/**
 * Reads an optional string, blank meaning none.
 * @param value - Raw argument
 * @param name - Its name for the error
 * @returns {string | undefined} The text
 * @throws {TypeError} For anything but a string
 */
export function optionalString(value: unknown, name: string): string | undefined {
  return isUnset(value) ? undefined : requiredString(value, name);
}

/**
 * Reads an optional flag.
 * @param value - Raw argument
 * @param name - Its name for the error
 * @returns {boolean | undefined} The flag, undefined when left out
 * @throws {TypeError} For anything but a boolean
 */
export function optionalFlag(value: unknown, name: string): boolean | undefined {
  if (value === undefined || typeof value === "boolean") return value;
  throw new TypeError(`${name} must be a boolean`);
}

/**
 * Reads an optional index whose default is 0, so the 0 OMP sends for an unused number and a
 * missing one are the same.
 * @param value - Raw argument
 * @param name - Its name for the error
 * @returns {number | undefined} The index, undefined for 0
 * @throws {TypeError} For anything but a number
 */
export function optionalIndex(value: unknown, name: string): number | undefined {
  if (value === undefined || value === 0) return undefined;
  if (typeof value === "number") return value;
  throw new TypeError(`${name} must be a number`);
}

/** A hex argument: its name for the error, the pattern of its schema and what the pattern asks. */
interface HexArgument {
  readonly name: string;
  readonly pattern: string;
  readonly shape: string;
}

/**
 * Reads hex under the pattern of its schema.
 * @param value - Raw argument
 * @param argument - Name, pattern and accepted shape
 * @returns {string} The digits without 0x
 * @throws {TypeError} When the text does not match
 */
export function hexArgument(value: unknown, argument: HexArgument): string {
  const { name, pattern, shape } = argument;
  const text = requiredString(value, name);
  if (!new RegExp(pattern, "u").test(text)) throw new TypeError(`${name} must be ${shape} as hex`);
  return text.replace(/^0x/u, "");
}

/** A closed set: its name for the error and the values it takes. */
interface ChoiceArgument<Value extends string> {
  readonly name: string;
  readonly allowed: readonly Value[];
}

/**
 * Picks one value out of a closed set, blank meaning none.
 * @param value - Raw argument
 * @param argument - Name and the values it takes
 * @returns {Value | undefined} The value, undefined when left out
 * @throws {RangeError} When it is not in the set
 */
export function optionalChoice<const Value extends string>(
  value: unknown,
  argument: ChoiceArgument<Value>,
): Value | undefined {
  if (isUnset(value)) return undefined;
  const matched = argument.allowed.find((candidate) => candidate === value);
  if (matched !== undefined) return matched;
  throw new RangeError(`${argument.name} must be one of ${argument.allowed.join(", ")}`);
}

/** An object argument: its name for the error and the keys the schema lists. */
interface ObjectArgument {
  readonly name: string;
  readonly keys: readonly string[];
}

/**
 * Reads an object argument, refusing any key the schema does not list.
 * @param value - Raw argument
 * @param argument - Name and keys
 * @returns {Readonly<Record<string, unknown>>} The object, its values still raw
 * @throws {TypeError} When it is no object or carries another key
 */
export function closedObject(
  value: unknown,
  argument: ObjectArgument,
): Readonly<Record<string, unknown>> {
  const { name, keys } = argument;
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new TypeError(`${name} must be an object with ${keys.join(", ")}`);
  }
  const entries: [string, unknown][] = Object.entries(value);
  if (entries.some(([key]) => !keys.includes(key))) {
    throw new TypeError(`${name} takes only ${keys.join(", ")}`);
  }
  return Object.fromEntries(entries);
}
