import type { McpServerInfo } from "@agntn/tools/mcp";
import { version } from "./version.ts";

/** How the server introduces itself, so a connector card says more than a name. */
export const serverInfo = {
  name: "signatures",
  version,
  description:
    "Sign and verify messages in the format each wallet writes: signmessage, BIP322, EIP-191, EIP-712, OpenPGP and the Ed25519 chains, plus the key a reused nonce gives away. Made for public and disposable keys, so keep real ones out of the transcript.",
} satisfies McpServerInfo;
