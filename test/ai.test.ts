import { describe, expect, it } from "vite-plus/test";
import { signaturesAiTools } from "../src/ai.ts";
import { signaturesTools } from "../src/tools.ts";
import { KEY, ethereumVectors } from "./fixtures/messages.ts";
import { openpgpVectors } from "./fixtures/openpgp.ts";

const options = { toolCallId: "call-1", messages: [], context: {} };

describe("@agntn/signatures/ai", () => {
  it("offers every tool MCP, Pi and OMP list, under the same name and in the same order", () => {
    expect(Object.keys(signaturesAiTools)).toEqual(signaturesTools.map((tool) => tool.name));
  });

  it("asks before exactly the two tools that sign", () => {
    const asking = Object.entries(signaturesAiTools)
      .filter(([, tool]) => tool.needsApproval === true)
      .map(([name]) => name);
    expect(asking).toEqual(["signatures_message_sign", "signatures_bip322_sign"]);
  });

  it("signs and verifies through the shared executors", async () => {
    const [message, , signature] = ethereumVectors.messages[1];
    const signed = await signaturesAiTools.signatures_message_sign.execute?.(
      { chain: "ethereum", message, privateKey: KEY },
      options,
    );
    expect(signed).toMatchObject({ signature, publicKey: ethereumVectors.publicKey });
    const { address } = ethereumVectors;
    const verdict = await signaturesAiTools.signatures_message_verify.execute?.(
      { chain: "ethereum", message, signature, address },
      options,
    );
    expect(verdict).toMatchObject({ format: "eip191", valid: true });
  });

  /** AI SDK output keeps the answer under `text`, so signed text may not land there too. */
  it("keeps the signed text of an OpenPGP message apart from the answer", async () => {
    const { signed } = openpgpVectors.ed25519;
    const output: unknown = await signaturesAiTools.signatures_openpgp_inspect.execute?.(
      { armor: signed },
      options,
    );
    if (typeof output !== "object" || output === null) throw new Error("The tool gave no object");
    expect("signedText" in output && output.signedText).toMatch(/^Ten words/mu);
    expect("text" in output && output.text).toMatch(/^Signed text: "/u);
  });
});
