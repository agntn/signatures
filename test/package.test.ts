import { execFileSync } from "node:child_process";
import {
  existsSync,
  globSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vite-plus/test";
import pkg from "../package.json" with { type: "json" };
import { signaturesTools } from "../src/tools.ts";
import { KEY, ethereumVectors } from "./fixtures/messages.ts";
import { ompToolContext, registerOmpExtension } from "./fixtures/omp-host.ts";
import { loadPiExtension } from "./fixtures/pi-host.ts";

vi.mock("@oh-my-pi/pi-coding-agent", () => ({}));

const root = fileURLToPath(new URL("..", import.meta.url));

/** Subpaths of `exports` that are one message format or primitive, not a surface for agents. */
const FORMATS = Object.keys(pkg.exports)
  .map((path) => path.replace(/^\.\/?/u, ""))
  .filter((name) => !["", "ai", "mcp"].includes(name));

/** Modules in `src/` that are no entry of their own, plus the two that only `bin` and hosts load. */
const INTERNAL = [
  "cli",
  "cli-commands",
  "server-info",
  "source-change",
  "tool-contract",
  "tools",
  "version",
];

const [message, , signature] = ethereumVectors.messages[1];
const { address } = ethereumVectors;

describe("package.json", () => {
  it("exports every entry in src/ and nothing else", () => {
    const entries = readdirSync(join(root, "src"))
      .filter((file) => file.endsWith(".ts"))
      .map((file) => basename(file, ".ts"))
      .filter((name) => !INTERNAL.includes(name))
      .map((name) => (name === "index" ? "." : `./${name}`));
    expect(Object.keys(pkg.exports).toSorted()).toEqual(entries.toSorted());
    for (const [path, target] of Object.entries(pkg.exports)) {
      const name = path === "." ? "index" : path.slice(2);
      expect(target).toEqual({ types: `./dist/${name}.d.mts`, import: `./dist/${name}.mjs` });
    }
  });
});

describe.skipIf(!existsSync(join(root, "dist/index.mjs")))("the packed package", () => {
  let consumer = "";
  let installed = "";

  /** pnpm packs what npm would publish, `catalog:` resolved; the build stays as it is. */
  beforeAll(() => {
    consumer = mkdtempSync(join(tmpdir(), "signatures-pack-"));
    const scope = join(consumer, "node_modules/@agntn");
    installed = join(scope, "signatures");
    mkdirSync(installed, { recursive: true });
    const pack = ["pack", "--pack-destination", consumer, "--config.ignore-scripts=true"];
    execFileSync("pnpm", pack, { cwd: root, stdio: "ignore" });
    const [tarball = ""] = globSync("*.tgz", { cwd: consumer });
    execFileSync("tar", ["-xzf", tarball, "-C", installed, "--strip-components=1"], {
      cwd: consumer,
    });
    for (const name of [...Object.keys(pkg.dependencies), "@types/node", "ai"]) {
      const link = join(consumer, "node_modules", name);
      mkdirSync(join(link, ".."), { recursive: true });
      symlinkSync(join(root, "node_modules", name), link, "dir");
    }
    writeFileSync(join(consumer, "package.json"), '{ "type": "module" }');
  }, 60_000);

  afterAll(() => {
    if (consumer) rmSync(consumer, { recursive: true, force: true });
  });

  /* Runs a module in the consumer and reads the JSON it prints. */
  const evaluate = (script: string): unknown =>
    JSON.parse(
      execFileSync(process.execPath, ["--input-type=module", "-e", script], {
        cwd: consumer,
        encoding: "utf8",
      }),
    );

  it("declares exactly the packages its files import", () => {
    const imported = new Set<string>();
    for (const file of globSync("{dist,extensions}/**/*.{mjs,mts,ts}", { cwd: installed })) {
      const code = readFileSync(join(installed, file), "utf8");
      for (const [, specifier = ""] of code.matchAll(/(?:from|import)\s*\(?\s*"([^"./][^"]*)"/gu)) {
        const name = /^(?:@[^/]+\/)?[^/]+/u.exec(specifier)?.[0] ?? "";
        if (!name.startsWith("node:")) imported.add(name);
      }
    }
    const declared = [...Object.keys(pkg.dependencies), ...Object.keys(pkg.peerDependencies)];
    /** Pi brings its TUI along, and AI SDK is a peer whose types `@agntn/tools` names. */
    const expected = [...declared.filter((name) => name !== "ai"), "@earendil-works/pi-tui"];
    expect([...imported].toSorted()).toEqual(expected.toSorted());
  });

  it("pins its dependencies and ships docs, license and no source", () => {
    const manifest: unknown = JSON.parse(readFileSync(join(installed, "package.json"), "utf8"));
    expect(JSON.stringify(manifest)).not.toMatch(/"(?:catalog|workspace|link|file):/u);
    const shipped = readdirSync(installed).toSorted();
    expect(shipped).toEqual(["LICENSE", "README.md", "dist", "extensions", "package.json"]);
  });

  it("signs and verifies through each entry", () => {
    const script = `
      import { sign, verify, recover, chains } from "@agntn/signatures";
      import * as eip191 from "@agntn/signatures/eip191";
      import * as bip322 from "@agntn/signatures/bip322";
      import { inspect } from "@agntn/signatures/openpgp";
      import { recoverReusedNonce } from "@agntn/signatures/secp256k1";
      import { signaturesAiTools } from "@agntn/signatures/ai";
      import { createMcpServer } from "@agntn/signatures/mcp";
      const privateKey = Uint8Array.fromHex("${KEY}");
      const signature = sign(${JSON.stringify(message)}, { chain: "ethereum", privateKey });
      const taproot = bip322.sign("m", { privateKey, addressType: "taproot" });
      console.log(JSON.stringify({
        signature,
        valid: verify(${JSON.stringify(message)}, { chain: "base", signature, address: "${address}" }),
        signer: recover(${JSON.stringify(message)}, { chain: "ethereum", signature }).address,
        same: eip191.sign(${JSON.stringify(message)}, { privateKey }) === signature,
        taproot: taproot.slice(0, 3),
        chains: chains().length,
        functions: [inspect, recoverReusedNonce, createMcpServer].map((each) => typeof each),
        tools: Object.keys(signaturesAiTools).length,
      }));
    `;
    expect(evaluate(script)).toEqual({
      signature,
      valid: true,
      signer: address,
      same: true,
      taproot: "smp",
      chains: 25,
      functions: ["function", "function", "function"],
      tools: signaturesTools.length,
    });
  });

  it.each(FORMATS)("loads no registry, tool or foreign format behind %s", (name) => {
    const script = `
      import { registerHooks } from "node:module";
      const loaded = [];
      registerHooks({
        load(url, context, next) {
          loaded.push(url.split("/").at(-1).replace(".mjs", ""));
          return next(url, context);
        },
      });
      const entry = await import("@agntn/signatures/${name}");
      console.log(JSON.stringify({ loaded, names: Object.keys(entry) }));
    `;
    const { loaded, names } = evaluate(script) as { loaded: string[]; names: string[] };
    expect(names.length).toBeGreaterThan(1);
    /** BIP322 reads signmessage's base64 for P2PKH addresses, so it brings BIP137 along. */
    const own = name === "bip322" ? ["bip322", "bip137"] : [name];
    const foreign = ["registry", "tools", "tool-operations", "tool-contract", ...FORMATS].filter(
      (each) => !own.includes(each),
    );
    /** The curves package has an `ed25519` and a `secp256k1` of its own. */
    const curves = new Set(["ed25519", "secp256k1"]);
    expect(loaded.filter((each) => foreign.includes(each) && !curves.has(each))).toEqual([]);
  });

  it("gives a TypeScript consumer types that hold without skipLibCheck", () => {
    writeFileSync(
      join(consumer, "consumer.ts"),
      `
      import { sign, verify, type Message } from "@agntn/signatures";
      import * as bip137 from "@agntn/signatures/bip137";
      import * as bip322 from "@agntn/signatures/bip322";
      import * as eip712 from "@agntn/signatures/eip712";
      import * as monero from "@agntn/signatures/monero";
      const message: Message = "m";
      const privateKey = new Uint8Array(32).fill(1);
      const signature: string = sign(message, { chain: "ethereum", privateKey });
      export const valid: boolean = verify(message, { chain: "ethereum", signature, address: "0x" });
      export const state: "valid" | "invalid" | "inconclusive" = bip322.verify("m", { signature, address: "bc1" }).state;
      export const signer: bip137.Signer = bip137.recover("m", { signature, chain: "litecoin" });
      export const typed: string = eip712.sign({ types: {}, primaryType: "A", domain: {}, message: {} }, { privateKey });
      // @ts-expect-error a key in hex
      monero.sign("m", { privateKey: "00" });
      // @ts-expect-error a signer named twice
      bip137.verify("m", { signature, address: "1", publicKey: "02" });
      `,
    );
    writeFileSync(
      join(consumer, "tsconfig.json"),
      JSON.stringify({
        compilerOptions: {
          strict: true,
          exactOptionalPropertyTypes: true,
          noEmit: true,
          module: "nodenext",
          target: "esnext",
          lib: ["esnext"],
          types: ["node"],
        },
        files: ["consumer.ts"],
      }),
    );
    const tsc = join(root, "node_modules/typescript/bin/tsc");
    expect(() =>
      execFileSync(process.execPath, [tsc, "-p", consumer], { encoding: "utf8", stdio: "pipe" }),
    ).not.toThrow();
  }, 60_000);

  it("starts the bin it names", () => {
    const bin = join(installed, pkg.bin.signatures);
    const check = ["message-verify", "ethereum", message, signature, `--address=${address}`];
    const verdict = execFileSync(process.execPath, [bin, ...check], { encoding: "utf8" });
    expect(verdict).toBe("Signature is valid (EIP-191)\n");
    expect(readFileSync(bin, "utf8")).toMatch(/^#!\/usr\/bin\/env node\n/u);
  });

  it("runs a tool from both extensions with the shipped files alone", async () => {
    const args = { chain: "ethereum", message, privateKey: KEY };
    const [piPath = ""] = pkg.pi.extensions;
    const pi = await loadPiExtension(join(installed, piPath));
    const fromPi = await pi
      .tool("signatures_message_sign")
      .execute("packed", args, undefined, undefined, pi.context);
    expect(fromPi.details).toMatchObject({ signature });

    const [ompPath = ""] = pkg.omp.extensions;
    const loaded: unknown = await import(pathToFileURL(join(installed, ompPath)).href);
    const register: unknown =
      typeof loaded === "object" && loaded !== null ? Reflect.get(loaded, "default") : undefined;
    if (typeof register !== "function") {
      throw new TypeError("The OMP extension has no default export");
    }
    const host = await registerOmpExtension(async (api) => {
      await Reflect.apply(register, undefined, [api]);
    });
    const omp = host.tool("signatures_message_sign");
    const fromOmp = await omp.execute("packed", args, undefined, undefined, ompToolContext);
    expect(fromOmp.details).toEqual(fromPi.details);
  }, 60_000);
});
