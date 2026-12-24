import { ToolInputError, wireSchema } from "@agntn/tools";
import type { ToolDefinition } from "@oh-my-pi/pi-coding-agent";
import { describe, expect, it, vi } from "vite-plus/test";

/** An empty package root, so a runtime import of `Text`, gone since OMP 19.2, fails as it does on load. */
vi.mock("@oh-my-pi/pi-coding-agent", () => ({}));
/** Compiled OMP injects no TUI barrel, so loading it has to fail the test. */
vi.mock("@oh-my-pi/pi-coding-agent/tui", () => {
  throw new Error("The OMP host does not inject the TUI barrel");
});

import signaturesExtension from "../extensions/omp/signatures.ts";
import { signaturesTools } from "../src/tools.ts";
import { KEY, ethereumVectors } from "./fixtures/messages.ts";
import {
  ompTestThemes,
  ompToolContext,
  registerOmpExtension,
  renderedRows,
} from "./fixtures/omp-host.ts";

const CONTROL_BYTES = /\p{Cc}/u;

async function registerTool(name: string): Promise<ToolDefinition> {
  return (await registerOmpExtension(signaturesExtension)).tool(name);
}

describe("OMP extension", () => {
  it("registers the shared definitions with the approval each effect asks for", async () => {
    const host = await registerOmpExtension(signaturesExtension);

    expect([...host.tools.keys()]).toEqual(signaturesTools.map((tool) => tool.name));
    expect(host.labels).toEqual(["Signatures"]);
    for (const definition of signaturesTools) {
      const tool = host.tool(definition.name);
      expect(tool.label).toBe(definition.title);
      expect(tool.approval).toBe(definition.effect);
      expect(tool.parameters).toEqual(wireSchema(definition));
    }
  });

  it("answers through the shared executors and refuses what the schema rejects", async () => {
    const tool = await registerTool("signatures_message_sign");
    const [message, , signature] = ethereumVectors.messages[1];
    const args = { chain: "ethereum", message, privateKey: KEY };
    const result = await tool.execute("call-1", args, undefined, undefined, ompToolContext);
    expect(result.details).toMatchObject({ signature, format: "eip191" });

    const extra = { ...args, recovered: true };
    const call = tool.execute("call-1", extra, undefined, undefined, ompToolContext);
    await expect(call).rejects.toThrow(ToolInputError);
  });

  /** OMP fills the options a model leaves alone, and drops only what the schema refuses. */
  it("takes the zeros OMP sends for unused numbers", async () => {
    const tool = await registerTool("signatures_message_sign");
    const [message, , signature] = ethereumVectors.messages[1];
    const args = { chain: "ethereum", message, privateKey: KEY, account: 0, addressIndex: 0 };
    const result = await tool.execute("call-1", args, undefined, undefined, ompToolContext);
    expect(result.details).toMatchObject({ signature });
  });

  describe.each(Object.entries(ompTestThemes))("renderers on %s", (_host, theme) => {
    it("shows the chain and the message, cleaned, and never the key", async () => {
      const tool = await registerTool("signatures_message_sign");
      const args = {
        chain: "bitcoin",
        message: "\u001B]0;evil\u0007pay\u001B[31m me\nnow\u202E",
        privateKey: KEY,
      };
      const text = renderedRows(
        tool.renderCall?.(args, { expanded: false, isPartial: false }, theme),
      );

      expect(text).not.toMatch(CONTROL_BYTES);
      expect(text).not.toContain(KEY.slice(0, 8));
      expect(text).toContain("accent(Sign Message)");
      expect(text).toContain("bitcoin");
    });

    it("draws the answer under the title", async () => {
      const tool = await registerTool("signatures_message_verify");
      const result = {
        content: [{ type: "text" as const, text: "Signature is valid (EIP-191)" }],
        details: { chain: "ethereum", format: "eip191", valid: true },
      };
      const text = renderedRows(
        tool.renderResult?.(result, { expanded: false, isPartial: false }, theme),
      );

      expect(text).toContain("accent(Verify Message)");
      expect(text).toContain("Signature is valid (EIP-191)");
    });
  });
});
