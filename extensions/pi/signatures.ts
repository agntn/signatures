/** Pi extension exposing the signature tools. */
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { sanitizeLine } from "@agntn/tools";
import { registerPiTools, type PiRenderers } from "@agntn/tools/pi";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { Text } from "@earendil-works/pi-tui";

import type * as SignaturesTools from "../../dist/tools.d.mts";

const sourceModuleUrl = new URL("../../src/tools.ts", import.meta.url);
const distributionModuleUrl = new URL("../../dist/tools.mjs", import.meta.url);

/**
 * Loads the tool definitions, from the source in a checkout and the build in the package.
 * @returns {Promise<typeof SignaturesTools>} The definitions and the executor loader
 */
function loadTools(): Promise<typeof SignaturesTools> {
  return import(
    existsSync(fileURLToPath(sourceModuleUrl)) ? sourceModuleUrl.href : distributionModuleUrl.href
  ) as Promise<typeof SignaturesTools>;
}

/**
 * Narrows the call arguments Pi hands a renderer, which it types as `unknown`.
 * @param value - The arguments
 * @returns {value is Readonly<Record<string, unknown>>} Whether they are an object
 */
function isArguments(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === "object" && value !== null;
}

/**
 * Registers the signature tools; the executors load on the first call.
 * @param pi - Pi extension API
 */
export default async function signaturesExtension(pi: ExtensionAPI): Promise<void> {
  const { callSummaries, signaturesTools } = await loadTools();
  const renderers = Object.fromEntries(
    signaturesTools.map((tool): [string, PiRenderers] => [
      tool.name,
      {
        renderCall(args) {
          const summary = isArguments(args) ? callSummaries[tool.name]?.(args) : undefined;
          return new Text(sanitizeLine(summary ? `${tool.title}: ${summary}` : tool.title), 0, 0);
        },
      },
    ]),
  );
  registerPiTools(pi, signaturesTools, { renderers });
}
