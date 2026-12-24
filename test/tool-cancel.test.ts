import { invokeTool } from "@agntn/tools";
import { describe, expect, it } from "vite-plus/test";
import { messageSignTool } from "../src/tools.ts";
import { KEY_ONE } from "./fixtures/messages.ts";

describe("cancelled calls", () => {
  it("never answers with a signature after a cancel during the executor load", async () => {
    const cancel = new AbortController();
    const args = { chain: "ethereum", message: "m", privateKey: KEY_ONE };
    const call = invokeTool(messageSignTool, args, { signal: cancel.signal });
    cancel.abort();
    await expect(call).rejects.toMatchObject({ name: "AbortError" });
  });
});
