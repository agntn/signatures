import { defineBuildConfig } from "obuild/config";

export default defineBuildConfig({
  entries: [
    {
      /** One bundle, so every entry shares the format registry and the helpers under `_chunks/`. */
      type: "bundle",
      input: [
        "./src/index.ts",
        "./src/adr036.ts",
        "./src/bip137.ts",
        "./src/bip322.ts",
        "./src/ed25519.ts",
        "./src/eip191.ts",
        "./src/eip712.ts",
        "./src/monero.ts",
        "./src/openpgp.ts",
        "./src/polkadot.ts",
        "./src/secp256k1.ts",
        "./src/sep53.ts",
        "./src/sui.ts",
        "./src/tip191.ts",
        "./src/xrpl.ts",
        "./src/cli.ts",
        "./src/ai.ts",
        "./src/mcp.ts",
        "./src/tools.ts",
      ],
      /** No maps: the JS ones point at the wrong lines, the d.ts ones at a src/ we don't ship. */
      dts: { sourcemap: false },
    },
  ],
});
