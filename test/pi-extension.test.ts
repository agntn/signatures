import { fileURLToPath } from "node:url";

import { wireSchema } from "@agntn/tools";
import { describe, expect, it } from "vite-plus/test";

import { signaturesTools } from "../src/tools.ts";
import { KEY, ethereumVectors } from "./fixtures/messages.ts";
import { openpgpVectors } from "./fixtures/openpgp.ts";
import { loadPiExtension } from "./fixtures/pi-host.ts";

const extensionPath = fileURLToPath(new URL("../extensions/pi/signatures.ts", import.meta.url));

describe("Pi extension", () => {
  it("registers the shared definitions and nothing else", async () => {
    const host = await loadPiExtension(extensionPath);

    expect([...host.tools.keys()]).toEqual(signaturesTools.map((tool) => tool.name));
    for (const definition of signaturesTools) {
      const tool = host.tool(definition.name);
      expect(tool.label).toBe(definition.title);
      expect(tool.promptSnippet).toBe(definition.snippet);
      expect(tool.parameters).toEqual(wireSchema(definition));
    }
  });

  it("answers through the shared executors, with details", async () => {
    const host = await loadPiExtension(extensionPath);
    const [message, , signature] = ethereumVectors.messages[1];
    const signed = await host
      .tool("signatures_message_sign")
      .execute(
        "call-1",
        { chain: "ethereum", message, privateKey: KEY },
        undefined,
        undefined,
        host.context,
      );
    expect(signed.details).toMatchObject({ signature, format: "eip191" });

    const { signed: clearsigned, publicKey, fingerprint } = openpgpVectors.ed25519;
    const verdict = await host
      .tool("signatures_openpgp_verify")
      .execute(
        "call-2",
        { message: clearsigned, publicKey, fingerprint },
        undefined,
        undefined,
        host.context,
      );
    expect(verdict.details).toMatchObject({ state: "valid", identity: "match" });
  });

  it("fails a call the schema or the executor refuses", async () => {
    const host = await loadPiExtension(extensionPath);
    const tool = host.tool("signatures_message_sign");
    const args = { chain: "ethereum", message: "m", privateKey: KEY };

    // Pi records every returned value as a successful call; only a throw fails it.
    for (const [params, error] of [
      [{ ...args, privateKey: "00" }, "Invalid arguments at /privateKey"],
      [{ ...args, chain: "nope" }, 'Unknown chain "nope"'],
    ] as const) {
      await expect(
        tool.execute("call-1", params, undefined, undefined, host.context),
      ).rejects.toThrow(error);
    }
  });
});
