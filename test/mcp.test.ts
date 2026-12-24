import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { afterEach, describe, expect, it } from "vite-plus/test";
import { createMcpServer } from "../src/mcp.ts";
import { signaturesTools } from "../src/tools.ts";
import { KEY, ethereumVectors } from "./fixtures/messages.ts";

const openConnections: Array<{ close(): Promise<void> }> = [];

async function connectTestClient(): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createMcpServer();
  const client = new Client({ name: "signatures-test", version: "1.0.0" });
  openConnections.push(client, server);
  await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  return client;
}

/* Calls a tool over MCP and gives back what the model reads. */
async function call(
  name: string,
  args: Readonly<Record<string, unknown>>,
): Promise<{ isError: boolean; text: string }> {
  const client = await connectTestClient();
  const { content, isError = false } = await client.callTool({ name, arguments: args });
  const text = content.map((part) => (part.type === "text" ? part.text : "")).join("\n");
  return { isError, text };
}

afterEach(async () => {
  await Promise.all(openConnections.splice(0).map((connection) => connection.close()));
});

describe("signatures MCP server", () => {
  it("lists the shared definitions and marks the two that sign as writes", async () => {
    const client = await connectTestClient();
    const { tools } = await client.listTools();

    expect(tools.map((tool) => tool.name)).toEqual(signaturesTools.map((tool) => tool.name));
    for (const tool of tools) {
      const signs = tool.name.endsWith("_sign");
      expect(tool.annotations, tool.name).toMatchObject({
        readOnlyHint: !signs,
        destructiveHint: false,
        openWorldHint: false,
      });
      expect(tool.inputSchema, tool.name).toMatchObject({
        type: "object",
        additionalProperties: false,
      });
    }
  });

  it("signs a message and verifies the answer", async () => {
    const [message, , signature] = ethereumVectors.messages[1];
    const { address, publicKey } = ethereumVectors;
    const signing = { chain: "ethereum", message, privateKey: KEY };
    expect(await call("signatures_message_sign", signing)).toEqual({
      isError: false,
      text: `Signature: ${signature}\nPublic key: ${publicKey}\nFormat: EIP-191`,
    });
    const check = { chain: "ethereum", message, signature, address };
    expect(await call("signatures_message_verify", check)).toEqual({
      isError: false,
      text: "Signature is valid (EIP-191)",
    });
  });

  it("answers a call it refuses with an error, the key left out", async () => {
    for (const [args, error] of [
      [{ chain: "ethereum", message: "m", private_key: KEY }, "Invalid arguments"],
      [{ chain: "ethereum", message: "m", privateKey: `${KEY}00` }, "at /privateKey"],
      [{ chain: "nope", message: "m", privateKey: KEY }, 'Unknown chain "nope"'],
      [{ chain: "solana", message: "m", privateKey: KEY, prefix: "osmo" }, 'no "prefix"'],
    ] as const) {
      const { isError, text } = await call("signatures_message_sign", args);
      expect(isError).toBe(true);
      expect(text).toContain(error);
      expect(text).not.toContain(KEY);
    }
  });

  it("rejects prototype property names as unknown tools", async () => {
    expect(await call("toString", {})).toEqual({
      isError: true,
      text: 'Unknown signatures tool: "toString"',
    });
  });

  it("keeps an unknown tool name on one line, without control or hidden characters", async () => {
    const hostile = "safe\u001B[31m\u2028forged\u2029line\u202Eevil\u200Btail\u{E0041}";
    const { isError, text } = await call(hostile, {});

    expect(isError).toBe(true);
    expect(text).not.toMatch(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u);
    expect(text).toContain("forged line evil tail");
  });
});
