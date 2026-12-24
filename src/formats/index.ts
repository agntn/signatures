import type { FormatConstructor } from "../core/format.ts";
import { Adr036 } from "./adr036.ts";
import { Bip137 } from "./bip137.ts";
import { Bip322 } from "./bip322.ts";
import { Ed25519 } from "./ed25519.ts";
import { Eip191 } from "./eip191.ts";
import { Eip712 } from "./eip712.ts";
import { Monero } from "./monero.ts";
import { Polkadot } from "./polkadot.ts";
import { Sep53 } from "./sep53.ts";
import { Sui } from "./sui.ts";
import { Tip191 } from "./tip191.ts";
import { Xrpl } from "./xrpl.ts";

/**
 * Every format class the package ships. The first one that lists a chain is what `sign` writes
 * there, so BIP137 stands before BIP322 and `personal_sign` before typed data. Not in this list,
 * not in the registry; a test compares it with the files in this folder.
 */
export const builtins: readonly FormatConstructor[] = [
  Bip137,
  Bip322,
  Eip191,
  Tip191,
  Eip712,
  Ed25519,
  Adr036,
  Sep53,
  Sui,
  Polkadot,
  Xrpl,
  Monero,
];
