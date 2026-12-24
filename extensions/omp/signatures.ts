/** OMP extension exposing the signature tools. */
import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { registerOmpTools, type OmpRenderers } from "@agntn/tools/omp";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";

import type * as SignaturesTools from "../../dist/tools.d.mts";

const sourceModulePath = fileURLToPath(new URL("../../src/tools.ts", import.meta.url));

/**
 * Both specifiers stay literal: compiled OMP resolves bare imports only where it sees them.
 * @returns {Promise<typeof SignaturesTools>} The definitions and the executor loader
 */
function loadTools(): Promise<typeof SignaturesTools> {
  return (
    existsSync(sourceModulePath) ? import("../../src/tools.ts") : import("../../dist/tools.mjs")
  ) as Promise<typeof SignaturesTools>;
}

/**
 * Registers the signature tools; the executors load on the first call.
 * @param pi - OMP extension API supplied by the host
 */
export default async function signaturesExtension(pi: ExtensionAPI): Promise<void> {
  pi.setLabel("Signatures");
  const { callSummaries, signaturesTools } = await loadTools();
  const renderers = Object.fromEntries(
    Object.entries(callSummaries).map(([name, describeCall]): [string, OmpRenderers] => [
      name,
      { describeCall },
    ]),
  );
  registerOmpTools(pi, signaturesTools, { renderers });
}
