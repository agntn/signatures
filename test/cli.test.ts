import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { describe, expect, it } from "vite-plus/test";
import pkg from "../package.json" with { type: "json" };
import { signaturesTools } from "../src/tools.ts";
import { bip322Vectors } from "./fixtures/bip322.ts";
import { KEY, KEY_ONE, ethereumVectors } from "./fixtures/messages.ts";
import { reusedNonce2012 } from "./fixtures/nonce.ts";
import { openpgpVectors } from "./fixtures/openpgp.ts";

const switches = new Set([
  "CI",
  "FORCE_COLOR",
  "NO_COLOR",
  "NODE_DISABLE_COLORS",
  "SIGNATURES_DIST",
  "TEST",
]);
const env = {
  ...Object.fromEntries(Object.entries(process.env).filter(([key]) => !switches.has(key))),
  TERM: "xterm-256color",
};

function run(...args: readonly string[]) {
  const { status, stderr, stdout } = spawnSync(process.execPath, ["src/cli.ts", ...args], {
    encoding: "utf8",
    env,
  });
  return { code: status, stderr, stdout };
}

const [message, , signature] = ethereumVectors.messages[1];

describe("signatures CLI", () => {
  it("prints the usage and its errors without colors into a pipe", () => {
    const help = run("--help");
    const usage = run("message-sign", "--help");
    const unknown = run("nope");

    expect(help.stdout).toContain("USAGE signatures <command> [OPTIONS]");
    for (const { name } of signaturesTools) {
      const command = name.replace("signatures_", "").replaceAll("_", "-");
      expect(help.stdout).toMatch(new RegExp(`^ {2}${command} {2}`, "mu"));
    }
    expect(usage.stdout).toContain("USAGE signatures message-sign [OPTIONS] <CHAIN> <MESSAGE>");
    expect(unknown).toMatchObject({
      code: 1,
      stderr: 'Unknown command "nope"\nRun signatures --help for the commands\n',
    });
    for (const output of [help, usage, unknown]) {
      expect(output.stdout + output.stderr).not.toContain("\u001B");
    }
    expect(run("--version")).toMatchObject({ code: 0, stdout: `${pkg.version}\n` });
  });

  it("signs and verifies, in text and in JSON", () => {
    const signed = run("message-sign", "ethereum", message, `--private-key=${KEY}`);
    expect(signed).toMatchObject({ code: 0, stderr: "" });
    expect(signed.stdout).toContain(`Signature: ${signature}\n`);

    const { address } = ethereumVectors;
    const check = ["message-verify", "ethereum", message, signature, `--address=${address}`];
    expect(run(...check)).toMatchObject({ code: 0, stdout: "Signature is valid (EIP-191)\n" });
    expect(JSON.parse(run(...check, "--json").stdout)).toEqual({
      chain: "ethereum",
      format: "eip191",
      valid: true,
    });
  });

  it("takes an armored block, a list of objects and a bare witness as arguments", () => {
    const { address, message: text, signature: witness } = bip322Vectors.unprefixed;
    expect(run("bip322-verify", address, text, witness).stdout).toMatch(/^Signature is valid/u);

    const { first, second } = reusedNonce2012;
    const pair = [first, second].map(({ r, s, z }) => ({ r, s, z }));
    const recovered = run("secp256k1-nonce-recover", `--signatures=${JSON.stringify(pair)}`);
    expect(recovered.code).toBe(0);
    expect(recovered.stdout).toMatch(/^Recovered the private key of 03dbd0c6/u);
  });

  it("reads armored text from stdin", () => {
    const { signed, publicKey, fingerprint } = openpgpVectors.ed25519;
    const read = (args: readonly string[], input: string): string =>
      spawnSync(process.execPath, ["src/cli.ts", ...args], { encoding: "utf8", env, input }).stdout;
    expect(read(["openpgp-inspect", "-"], publicKey)).toContain(`Primary key: ${fingerprint}`);
    const verify = ["openpgp-verify", "-", `--public-key=${publicKey}`];
    expect(read(verify, signed)).toMatch(/^Signature is valid/u);
  });

  it("prints a no on stdout and exits with 1, so && stops there", () => {
    const { address } = ethereumVectors;
    const check = ["message-verify", "ethereum", "other", signature, `--address=${address}`];
    expect(run(...check)).toMatchObject({
      code: 1,
      stdout: "Signature is invalid (EIP-191)\n",
      stderr: "",
    });
    const json = run(...check, "--json");
    expect(json.code).toBe(1);
    expect(JSON.parse(json.stdout)).toMatchObject({ valid: false });

    const recover = ["message-recover", "--chain=ethereum", `--signature=${signature}`];
    expect(run(...recover, "--message=other").code).toBe(0);
    expect(run(...recover, `--message=${message}`, `--address=${address}`).code).toBe(0);
    const other = run(...recover, "--message=other", `--address=${address}`);
    expect(other.code).toBe(1);
    expect(other.stdout).toContain("Given address: no match");

    const [multisig] = bip322Vectors.inconclusive;
    const unsettled = run("bip322-verify", multisig.address, multisig.message, multisig.signature);
    expect(unsettled.code).toBe(1);
    expect(unsettled.stdout).toMatch(/^Signature is inconclusive/u);

    const { signed, publicKey, fingerprint } = openpgpVectors.ed25519;
    const pgp = ["openpgp-verify", signed, `--public-key=${publicKey}`];
    expect(run(...pgp, `--fingerprint=${fingerprint}`).code).toBe(0);
    expect(run(...pgp).code).toBe(0);
    const stranger = run(...pgp, `--fingerprint=${openpgpVectors.rsa.fingerprint}`);
    expect(stranger.code).toBe(1);
    expect(stranger.stdout).toContain("Identity: mismatch");
  });

  it("reports a cut full signature once in both Bitcoin verifiers", () => {
    const [{ message: text, address, signature: full }] = bip322Vectors.full;
    const cut = full.slice(0, 103);
    const refusal = { code: 1, stderr: "BIP322 signature ends early\n", stdout: "" };
    expect(run("bip322-verify", address, text, cut)).toEqual(refusal);
    expect(run("message-verify", "bitcoin", text, cut, `--address=${address}`)).toEqual(refusal);
  });

  it("fails a call it refuses in one line, without the key", () => {
    const wrong = [
      ["message-sign", "florincoin", "m", `--private-key=${KEY}`],
      ["message-sign", "ethereum", "m", `--private-key=${KEY}ff`],
      ["message-sign", "ethereum", "m", `--private-key=${KEY}`, "--prefix=osmo"],
      ["message-verify", "bitcoin", "m", "nonsense", `--address=${"1".repeat(30)}`],
      ["message-sign", "ethereum", "m", `--private-key=${KEY}`, "--nmae=x"],
    ];
    for (const args of wrong) {
      const { code, stderr, stdout } = run(...args);
      expect({ code, stdout }).toEqual({ code: 1, stdout: "" });
      expect(stderr.trimEnd().split("\n")).toHaveLength(1);
      expect(stderr).not.toContain(KEY);
      expect(stderr).not.toContain("    at ");
    }
  });
});

const root = fileURLToPath(new URL("..", import.meta.url));

/* Writes the module URLs the child loaded to `file` on exit; stderr cuts them at about 146 KB. */
function recordLoads(file: string) {
  return `data:text/javascript,${encodeURIComponent(`
  import { writeFileSync } from "node:fs";
  import { registerHooks } from "node:module";
  const loaded = [];
  registerHooks({
    load(url, context, nextLoad) {
      loaded.push(url);
      return nextLoad(url, context);
    },
  });
  process.on("exit", () => writeFileSync(${JSON.stringify(file)}, JSON.stringify(loaded)));
`)}`;
}

/* Every module URL a command loads. */
function loadsOf(command: readonly string[], input?: string) {
  const record = mkdtempSync(join(tmpdir(), "signatures-loaded-"));
  const file = join(record, "loaded.json");
  try {
    const child = spawnSync(process.execPath, ["--import", recordLoads(file), ...command], {
      encoding: "utf8",
      env,
      input,
      timeout: 20_000,
    });
    const loaded: unknown = existsSync(file) ? JSON.parse(readFileSync(file, "utf8")) : [];
    const urls = Array.isArray(loaded) ? loaded.filter((url) => typeof url === "string") : [];
    return { child, urls };
  } finally {
    rmSync(record, { recursive: true, force: true });
  }
}

const initialize = `${JSON.stringify({
  jsonrpc: "2.0",
  id: 1,
  method: "initialize",
  params: {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "signatures-test", version: "1.0.0" },
  },
})}\n`;

/** What an MCP client sends before the first call. */
const listing = `${initialize}${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n${JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" })}\n`;

/**
 * Runs `mcp` from a built bin, answers one initialize request and tells where the server came
 * from. stdin closes after the request, so the server exits on its own.
 * @param base - Package root the bin sits in.
 * @param extraEnv - Environment on top of the shared one.
 * @returns {{ code: number | null, from: string, name: string | undefined, stderr: string }} The
 * exit code, where the server came from, the server name from the reply and stderr.
 */
function serve(base: string, extraEnv: Readonly<Record<string, string>> = {}) {
  const record = mkdtempSync(join(tmpdir(), "signatures-loaded-"));
  const file = join(record, "loaded.json");
  let child;
  let loaded: unknown = [];
  try {
    child = spawnSync(
      process.execPath,
      ["--import", recordLoads(file), join(base, "dist/cli.mjs"), "mcp"],
      { encoding: "utf8", env: { ...env, ...extraEnv }, input: initialize, timeout: 20_000 },
    );
    if (existsSync(file)) loaded = JSON.parse(readFileSync(file, "utf8"));
  } finally {
    rmSync(record, { recursive: true, force: true });
  }
  const { status, stderr, stdout } = child;
  const urls = Array.isArray(loaded) ? loaded.filter((url) => typeof url === "string") : [];
  const source = urls.includes(pathToFileURL(join(base, "src/mcp.ts")).href);
  const bundle = urls.some((url) => url.endsWith("/node_modules/@agntn/tools/dist/mcp.mjs"));
  let from: "bundle" | "source" | "unknown" = "unknown";
  if (source) from = "source";
  else if (bundle) from = "bundle";
  const name = /"serverInfo":\{"name":"([^"]+)"/.exec(stdout)?.[1];
  return { code: status, from, name, stderr };
}

/**
 * A run that answered the initialize request.
 * @param from - Where the server has to come from.
 * @returns {{ code: number, from: string, name: string }} The fields `serve` has to match.
 */
function served(from: "bundle" | "source") {
  return { code: 0, from, name: "signatures" };
}

const refused = {
  isError: true,
  content: [
    { type: "text", text: "src/ changed under this server, restart it to load the new code" },
  ],
};

/**
 * Starts `mcp` from the built bin of a checkout copy and connects a client to it.
 * @param patches - Rewrites of files under `src/`, keyed by their path there.
 * @param reuse - A copy made by an earlier call, served again as it stands.
 * @returns {Promise<{ checkout: string, client: Client }>} The copy and the connected client.
 */
async function checkoutServer(
  patches: Readonly<Record<string, (source: string) => string>> = {},
  reuse?: string,
) {
  const checkout = reuse ?? mkdtempSync(join(tmpdir(), "signatures-cli-"));
  if (reuse === undefined) {
    for (const entry of ["dist", "src", "package.json"]) {
      cpSync(join(root, entry), join(checkout, entry), { recursive: true });
    }
    symlinkSync(join(root, "node_modules"), join(checkout, "node_modules"), "dir");
  }
  for (const [file, patch] of Object.entries(patches)) {
    const path = join(checkout, "src", file);
    const source = readFileSync(path, "utf8");
    const patched = patch(source);
    if (patched === source) throw new Error(`The patch of ${file} no longer fits its source`);
    writeFileSync(path, patched);
  }
  const client = new Client(
    { name: "signatures-test", version: "1.0.0" },
    { versionNegotiation: { mode: "legacy" } },
  );
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [join(checkout, "dist/cli.mjs"), "mcp"],
      env,
      stderr: "ignore",
    }),
  );
  return { checkout, client };
}

/** Both builds of `signatures mcp`, each met by a 2026 client and by a 2025 one. */
const sessions = [
  { client: "2026", from: "source", env: {}, mode: { pin: "2026-07-28" }, era: /^2026-07-28$/u },
  {
    client: "2026",
    from: "bundle",
    env: { SIGNATURES_DIST: "1" },
    mode: { pin: "2026-07-28" },
    era: /^2026-07-28$/u,
  },
  { client: "2025", from: "source", env: {}, mode: "legacy", era: /^2025-/u },
  {
    client: "2025",
    from: "bundle",
    env: { SIGNATURES_DIST: "1" },
    mode: "legacy",
    era: /^2025-/u,
  },
] as const;

/* A signing call; key 1 and an ed25519 chain keep it cheap. */
const signing = (text: string) => ({
  name: "signatures_message_sign",
  arguments: { chain: "solana", message: text, privateKey: KEY_ONE },
});

/** The call every session makes. */
const call = signing("m");

/** Where `signMessage` has read its arguments and is about to sign. */
const SIGNING_LINE = "  const signature = format.sign(message, options);";

/**
 * Connects a client of one protocol era to the built bin.
 * @param extraEnv - Environment on top of the shared one.
 * @param mode - `legacy` opens with initialize, a pin with `server/discover`.
 * @returns {Promise<Client>} The connected client.
 */
async function connect(
  extraEnv: Readonly<Record<string, string>>,
  mode: "legacy" | Readonly<{ pin: string }>,
) {
  const client = new Client(
    { name: "signatures-test", version: "1.0.0" },
    { versionNegotiation: { mode } },
  );
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: [join(root, "dist/cli.mjs"), "mcp"],
      env: { ...env, ...extraEnv },
      stderr: "ignore",
    }),
  );
  return client;
}

describe("what a command loads", () => {
  it.each([
    ["the help", ["src/cli.ts", "--help"], undefined],
    ["an MCP listing", ["src/cli.ts", "mcp"], listing],
  ] as const)("keeps the executors and the curves out of %s", (_, command, input) => {
    const { child, urls } = loadsOf(command, input);
    expect(child.status).toBe(0);
    expect(child.stdout).toContain(
      input === undefined ? "message-sign" : "signatures_message_sign",
    );
    expect(urls.some((url) => url.endsWith("/src/tools.ts"))).toBe(true);
    const heavy = urls.filter((url) => /tool-operations|@agntn\/(?:curves|hashes)/u.test(url));
    expect(heavy).toEqual([]);
  });
});

describe.skipIf(!existsSync(join(root, "dist/cli.mjs")))(
  "signatures mcp from the built bin",
  () => {
    it("serves the live source inside a checkout", () => {
      expect(serve(root)).toMatchObject(served("source"));
    });

    it("keeps the bundle under SIGNATURES_DIST=1", () => {
      expect(serve(root, { SIGNATURES_DIST: "1" })).toMatchObject(served("bundle"));
    });

    it.each(sessions)(
      "answers a $client client from the $from",
      async ({ env: extra, mode, era }) => {
        const client = await connect(extra, mode);
        try {
          expect(client.getNegotiatedProtocolVersion()).toMatch(era);
          const { tools } = await client.listTools();
          expect(tools.map((tool) => tool.name)).toEqual(signaturesTools.map((tool) => tool.name));
          const answer = await client.callTool(call);
          expect(answer.isError).not.toBe(true);
          expect(JSON.stringify(answer.content)).toContain("Format: Raw Ed25519");
        } finally {
          await client.close();
        }
      },
    );

    it.each(sessions.filter(({ client }) => client === "2026"))(
      "keeps a 2026 subscription open from the $from",
      async ({ env: extra, mode }) => {
        const client = await connect(extra, mode);
        try {
          const subscription = await client.listen({ toolsListChanged: true });
          const open = Symbol("open");
          expect(await Promise.race([subscription.closed, delay(500, open)])).toBe(open);
          expect((await client.callTool(call)).isError).not.toBe(true);
          await subscription.close();
          expect(await subscription.closed).toBe("local");
        } finally {
          await client.close();
        }
      },
    );

    it.each(sessions.filter(({ client }) => client === "2026"))(
      "keeps 2026 after a bare notification, from the $from",
      ({ env: extra }) => {
        const meta = {
          "io.modelcontextprotocol/protocolVersion": "2026-07-28",
          "io.modelcontextprotocol/clientInfo": { name: "signatures-test", version: "1.0.0" },
          "io.modelcontextprotocol/clientCapabilities": {},
        };
        const lines = [
          { jsonrpc: "2.0", id: 1, method: "server/discover", params: { _meta: meta } },
          { jsonrpc: "2.0", method: "notifications/roots/list_changed", params: {} },
          { jsonrpc: "2.0", id: 2, method: "tools/call", params: { ...call, _meta: meta } },
        ];
        const { stdout } = spawnSync(process.execPath, [join(root, "dist/cli.mjs"), "mcp"], {
          encoding: "utf8",
          env: { ...env, ...extra },
          input: lines.map((line) => `${JSON.stringify(line)}\n`).join(""),
          timeout: 20_000,
        });
        const replies = stdout
          .split("\n")
          .filter(Boolean)
          .map((line) => JSON.parse(line) as { id?: unknown });
        expect(replies.find((reply) => reply.id === 2)).toMatchObject({
          result: { resultType: "complete" },
        });
      },
    );

    it("keeps the bundle when the package sits under node_modules", () => {
      // Node refuses to strip types there, so a copy that ships `src` still takes the bundle.
      const cache = join(root, "node_modules/.cache");
      mkdirSync(cache, { recursive: true });
      const nested = mkdtempSync(join(cache, "signatures-cli-"));
      try {
        for (const entry of ["dist", "src", "package.json"]) {
          cpSync(join(root, entry), join(nested, entry), { recursive: true });
        }
        expect(serve(nested)).toMatchObject(served("bundle"));
      } finally {
        rmSync(nested, { recursive: true, force: true });
      }
    });

    it("keeps the bundle in a package that ships no src", () => {
      const packaged = mkdtempSync(join(tmpdir(), "signatures-cli-"));
      try {
        for (const entry of ["dist", "extensions", "package.json"]) {
          cpSync(join(root, entry), join(packaged, entry), { recursive: true });
        }
        symlinkSync(join(root, "node_modules"), join(packaged, "node_modules"), "dir");
        expect(serve(packaged)).toMatchObject(served("bundle"));
      } finally {
        rmSync(packaged, { recursive: true, force: true });
      }
    });

    it("refuses a call after a pull instead of mixing old and new modules", async () => {
      const { checkout, client } = await checkoutServer();
      try {
        await client.listTools();
        /** The incident in keys: a loaded module gains an export, a lazy one starts importing it. */
        const contract = join(checkout, "src/tool-contract.ts");
        const operations = join(checkout, "src/tool-operations/openpgp.ts");
        writeFileSync(contract, `${readFileSync(contract, "utf8")}export const ADDED = 1;\n`);
        writeFileSync(
          operations,
          readFileSync(operations, "utf8").replace(
            "import { MAX_OPENPGP_LENGTH }",
            "import { ADDED, MAX_OPENPGP_LENGTH }",
          ),
        );

        /** A tool or a schema the pull brought in is news to the old server too. */
        for (const each of [
          call,
          { name: call.name, arguments: { chian: "solana" } },
          { name: "signatures_added", arguments: {} },
        ]) {
          expect(await client.callTool(each)).toMatchObject(refused);
        }
      } finally {
        await client.close();
        rmSync(checkout, { recursive: true, force: true });
      }
    });

    it("refuses before the tool runs, not only after it answers", async () => {
      const { checkout, client } = await checkoutServer({
        "tool-operations/message.ts": (operations) =>
          `import { writeFileSync } from "node:fs";\n${operations.replace(
            SIGNING_LINE,
            `  writeFileSync(new URL("../../ran", import.meta.url), "");\n${SIGNING_LINE}`,
          )}`,
      });
      try {
        await client.listTools();
        writeFileSync(join(checkout, "src/pulled.ts"), "export {};\n");

        expect(await client.callTool(call)).toMatchObject(refused);
        expect(existsSync(join(checkout, "ran"))).toBe(false);
      } finally {
        await client.close();
        rmSync(checkout, { recursive: true, force: true });
      }
    });

    it("refuses a pull that lands while src/ is still loading", async () => {
      /** A module of the static graph writes into `src/` as it loads, the way a pull would. */
      const { checkout, client } = await checkoutServer({
        "tool-contract.ts": (contract) =>
          `import { writeFileSync } from "node:fs";\nwriteFileSync(new URL("./pulled.ts", import.meta.url), "export {};\\n");\n${contract}`,
      });
      try {
        expect(await client.callTool(call)).toMatchObject(refused);
      } finally {
        await client.close();
        rmSync(checkout, { recursive: true, force: true });
      }
    });

    it("refuses whatever a call returns once a pull lands mid-call", async () => {
      /** The executor writes into `src/` on every call, and the message `fails` makes it throw. */
      const { checkout, client } = await checkoutServer({
        "tool-operations/message.ts": (operations) =>
          `import { writeFileSync } from "node:fs";\n${operations.replace(
            SIGNING_LINE,
            `  writeFileSync(new URL(\`../pulled-\${message}.ts\`, import.meta.url), "export {};\\n");
  if (message === "fails") throw new Error("boom");
${SIGNING_LINE}`,
          )}`,
      });
      try {
        /** A lazy import may have read the pulled tree, so even a success isn't trusted. */
        expect(await client.callTool(signing("kept"))).toMatchObject(refused);

        const fresh = await checkoutServer({}, checkout);
        try {
          expect(await fresh.client.callTool(signing("fails"))).toMatchObject(refused);
        } finally {
          await fresh.client.close();
        }
      } finally {
        await client.close();
        rmSync(checkout, { recursive: true, force: true });
      }
    });

    it("lets progress through while it watches src/", async () => {
      const { checkout, client } = await checkoutServer({
        "tools.ts": (tools) =>
          tools.replace(
            "  execute: async (args, { signal }) => (await loadOperations(signal)).signMessage(args),",
            `  execute: async (args, { signal, progress }) => {
    progress?.("signing");
    return (await loadOperations(signal)).signMessage(args);
  },`,
          ),
      });
      const messages: unknown[] = [];
      try {
        const answer = await client.callTool(call, {
          onprogress: ({ message: step }) => messages.push(step),
        });
        expect(answer.isError).not.toBe(true);
        expect(messages).toEqual(["signing"]);
      } finally {
        await client.close();
        rmSync(checkout, { recursive: true, force: true });
      }
    });
  },
);
