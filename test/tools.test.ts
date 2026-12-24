import { invokeTool, type ToolDefinition } from "@agntn/tools";
import { describe, expect, it } from "vite-plus/test";
import { chains } from "../src/index.ts";
import { callSummaries, signaturesTools } from "../src/tools.ts";
import { bip322Vectors } from "./fixtures/bip322.ts";
import { evmRecoverTestVectors, tip712Vector } from "./fixtures/eip712.ts";
import {
  KEY,
  KEY_ONE,
  bip137Vectors,
  coreVectors,
  cosmosVector,
  ethereumVectors,
  injectiveVector,
  keyAddresses,
  polkadotVectors,
  suiVectors,
  tronVectors,
  xrplVectors,
} from "./fixtures/messages.ts";
import { moneroTestVectors } from "./fixtures/monero.ts";
import { knownNonceVectors, reusedNonceVector } from "./fixtures/nonce.ts";
import { openpgpVectors } from "./fixtures/openpgp.ts";

type Args = Readonly<Record<string, unknown>>;

const [core] = coreVectors;
if (core === undefined) throw new Error("fixture lost Core's vector");

function toolNamed(name: string): ToolDefinition {
  const tool = signaturesTools.find((each) => each.name === `signatures_${name}`);
  if (tool === undefined) throw new Error(`No tool signatures_${name}`);
  return tool;
}

/* The text a model reads after a call that passed the schema. */
async function answer(name: string, args: Args): Promise<string> {
  const { content } = await invokeTool(toolNamed(name), args, {});
  return content.map((part) => ("text" in part ? part.text : "")).join("\n");
}

/* The same without the schema, the way a host that skips it calls. */
async function bareAnswer(name: string, args: Args): Promise<string> {
  const { content } = await toolNamed(name).execute(args as never, {});
  return content.map((part) => ("text" in part ? part.text : "")).join("\n");
}

/* The message a call fails with, empty when it doesn't. */
async function failure(call: Promise<unknown>): Promise<string> {
  try {
    await call;
    return "";
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}

/* Every object schema under a schema, nested ones included. */
function objectSchemas(schema: unknown): object[] {
  if (typeof schema !== "object" || schema === null) return [];
  const nested = Object.values(schema).flatMap((value) => objectSchemas(value));
  return "type" in schema && schema.type === "object" ? [schema, ...nested] : nested;
}

describe("tool definitions", () => {
  it("keep the names, effects and shapes hosts rely on", () => {
    expect(signaturesTools.map(({ name, effect }) => `${name} ${effect}`)).toEqual([
      "signatures_message_sign write",
      "signatures_message_verify read",
      "signatures_message_recover read",
      "signatures_bip322_sign write",
      "signatures_bip322_verify read",
      "signatures_openpgp_inspect read",
      "signatures_openpgp_verify read",
      "signatures_secp256k1_nonce_recover read",
      "signatures_secp256k1_known_nonce_recover read",
    ]);
    for (const { name, input, snippet, title } of signaturesTools) {
      expect(title, name).toMatch(/^[A-Z0-9][A-Za-z0-9]*(?: [A-Z0-9][A-Za-z0-9]*)+$/u);
      expect(new TextEncoder().encode(snippet).length, name).toBeLessThanOrEqual(200);
      const objects = objectSchemas(input);
      expect(objects.length, name).toBeGreaterThan(0);
      for (const schema of objects) {
        expect(schema, name).toHaveProperty("additionalProperties", false);
      }
    }
  });

  it("put no key on a status line", () => {
    const secret = KEY.slice(0, 16);
    for (const [name, summary] of Object.entries(callSummaries)) {
      expect(toolNamed(name.replace("signatures_", "")).name).toBe(name);
      const line = summary({
        chain: "bitcoin",
        message: "m".repeat(100),
        privateKey: KEY,
        publicKey: KEY,
        nonce: KEY,
        signatures: [{ r: KEY }],
        signature: { r: KEY },
      });
      expect(line).not.toContain(secret);
      expect(line.length).toBeLessThan(80);
    }
  });
});

describe("signatures_message_sign and signatures_message_verify", () => {
  it.each(chains())("sign on %s and check under the key in the answer", async (chain) => {
    const signed = await answer("message_sign", { chain, message: "round trip", privateKey: KEY });
    const [, signature = "", publicKey = ""] =
      /^Signature: (\S+)\nPublic key: ([0-9a-f]+)\nFormat: .+$/u.exec(signed) ?? [];
    expect(publicKey).not.toBe("");
    expect(signed).not.toContain(KEY);
    const check = { chain, signature, publicKey };
    expect(await answer("message_verify", { ...check, message: "round trip" })).toMatch(
      /^Signature is valid \(/u,
    );
    expect(await answer("message_verify", { ...check, message: "round trip!" })).toMatch(
      /^Signature is invalid \(/u,
    );
  });

  it.each(chains())("read a blank or zero placeholder on %s as left out", async (chain) => {
    const unused = {
      addressType: "",
      scheme: " ",
      prefix: "",
      signingKey: "",
      account: 0,
      addressIndex: 0,
    };
    const signed = await bareAnswer("message_sign", {
      chain,
      message: "m",
      privateKey: `0x${KEY}`,
      ...unused,
    });
    const [, signature = "", publicKey = ""] =
      /^Signature: (\S+)\nPublic key: (\S+)/u.exec(signed) ?? [];
    const check = { chain, message: "m", signature: ` ${signature}\n`, publicKey };
    expect(await bareAnswer("message_verify", { ...check, address: "", prefix: "" })).toContain(
      "Signature is valid",
    );
  });

  it("verify by the address alone where it settles the signer", async () => {
    const [text, , ethereum] = ethereumVectors.messages[1];
    const [tronText, , tron] = tronVectors.messages[1];
    const [suiText, , bare] = suiVectors.messages[1];
    const sui = Uint8Array.of(
      0,
      ...Uint8Array.fromHex(bare),
      ...Uint8Array.fromHex(suiVectors.ed25519.publicKey),
    ).toBase64();
    const calls: readonly (readonly [string, string, string, string])[] = [
      ["bitcoin", core.message, core.signature, core.address ?? ""],
      ["ethereum", text, ethereum, ethereumVectors.address.toLowerCase()],
      ["tron", tronText, tron, tronVectors.address],
      ["cosmos", cosmosVector.message, cosmosVector.signature, cosmosVector.address],
      ["xrpl", xrplVectors.message, xrplVectors.secp256k1.signature, xrplVectors.secp256k1.address],
      ["sui", suiText, sui, suiVectors.ed25519.address],
      [
        "polkadot",
        polkadotVectors.message,
        polkadotVectors.ed25519.rawSignature,
        polkadotVectors.ed25519.addresses[0],
      ],
      [
        "monero",
        "foo",
        moneroTestVectors.signatures[1].spend,
        moneroTestVectors.wallets[0].address,
      ],
      [" Cosmos ", injectiveVector.message, injectiveVector.signature, injectiveVector.address],
    ];
    for (const [chain, message, signature, address] of calls) {
      const verdict = await answer("message_verify", { chain, message, signature, address });
      expect(verdict, chain).toMatch(/^Signature is valid/u);
    }
    const { address, message, signature } = bip322Vectors.unprefixed;
    expect(await answer("message_verify", { chain: "bitcoin", message, signature, address })).toBe(
      "Signature is valid (BIP322)",
    );
  });

  it("tell a Monero view key signature apart from one that proves control of the funds", async () => {
    const { address } = moneroTestVectors.wallets[0];
    const { message, view: signature } = moneroTestVectors.signatures[1];
    const check = { chain: "monero", message, signature, address };
    expect(await failure(answer("message_verify", check))).toContain("The view key made this");
    expect(await answer("message_verify", { ...check, signingKey: "view" })).toBe(
      "Signature is valid (Monero message)",
    );
    expect(await answer("message_verify", { ...check, signingKey: "spend" })).toBe(
      "Signature is invalid (Monero message)",
    );
  });

  it("never pass a time lock off as a plain yes", async () => {
    const [{ message, signature, address }] = bip322Vectors.full;
    const call = answer("message_verify", { chain: "bitcoin", message, signature, address });
    expect(await failure(call)).toContain("holds only from lock time 2016 and sequence 2016");
  });

  it("recover the same signer for testnet where an address has one form", async () => {
    const [message, , signature] = ethereumVectors.messages[1];
    const args = { chain: "Ethereum", message, signature };
    const mainnet = await answer("message_recover", args);
    expect(mainnet).toContain(`Address: ${ethereumVectors.address}`);
    expect(await answer("message_recover", { ...args, network: "testnet" })).toBe(mainnet);
  });

  it("take an uncompressed public key with 0x in front", async () => {
    const [message, , signature] = ethereumVectors.messages[1];
    const publicKey = `0x${ethereumVectors.publicKey}`;
    expect(
      await answer("message_verify", { chain: "ethereum", message, signature, publicKey }),
    ).toBe("Signature is valid (EIP-191)");
  });

  it("call a signature that doesn't read an error, not a verdict", async () => {
    const { address } = ethereumVectors;
    const segwit = keyAddresses.bitcoin.segwit;
    /** The prefix and 60 bytes, so the base64 is whole and the witness is not. */
    const cut = bip322Vectors.simple[0].signature.slice(0, 83);
    for (const [args, error] of [
      [{ chain: "ethereum", signature: core.signature, address }, "65 bytes of r||s||v"],
      [{ chain: "bitcoin", signature: "nonsense", address: segwit }, "65 bytes of base64"],
      [{ chain: "bitcoin", signature: core.signature.slice(0, 60), address: segwit }, "65 bytes"],
      [{ chain: "litecoin", signature: core.signature.slice(0, -2), publicKey: KEY }, "65 bytes"],
      [{ chain: "bitcoin", signature: cut, address: segwit }, "BIP322 signature ends early"],
      [{ chain: "solana", signature: "00", publicKey: KEY }, "64 bytes"],
      [{ chain: "monero", signature: "SigV2", address }, "88 characters of base58"],
      [{ chain: "xrpl", signature: "3044", publicKey: "00" }, "DER on secp256k1"],
      [{ chain: "cosmos", signature: "abcd", address: cosmosVector.address }, "64 bytes"],
    ] as const) {
      expect(await failure(answer("message_verify", { message: "m", ...args }))).toContain(error);
    }
  });

  it("call one that reads but recovers no key invalid, as Core does", async () => {
    const empty = Uint8Array.of(31, ...new Uint8Array(64)).toBase64();
    const check = { chain: "bitcoin", message: core.message, address: core.address };
    expect(await answer("message_verify", { ...check, signature: empty })).toBe(
      "Signature is invalid (BIP137)",
    );
    const header = Uint8Array.fromBase64(core.signature);
    header[0] = 26;
    const call = answer("message_verify", { ...check, signature: header.toBase64() });
    expect(await failure(call)).toContain("27 to 42");
  });

  it("want one signer, and the key where an address only hashes it", async () => {
    const check = { chain: "ethereum", message: "m", signature: "00".repeat(65) };
    const both = { address: ethereumVectors.address, publicKey: ethereumVectors.publicKey };
    for (const signer of [{}, both]) {
      expect(await failure(answer("message_verify", { ...check, ...signer }))).toBe(
        "Pass exactly one of address and publicKey",
      );
    }
    for (const chain of ["aptos", "cardano", "ton"]) {
      const call = answer("message_verify", {
        chain,
        message: "m",
        signature: "00".repeat(64),
        address: "addr",
      });
      expect(await failure(call), chain).toContain("pass publicKey");
    }
  });

  it("name every chain after a wrong one", async () => {
    const error = await failure(
      answer("message_sign", { chain: "florincoin", message: "m", privateKey: KEY }),
    );
    expect(error).toBe(`Unknown chain "florincoin". Supported: ${chains().join(", ")}`);
  });
});

describe("signatures_message_recover", () => {
  const recovered = async (args: Args): Promise<string> => answer("message_recover", args);

  it("reads Core's signature and matches its address on the network it is from", async () => {
    const { message, signature, address } = core;
    const expected = [
      expect.stringMatching(/^Public key: 0[23][0-9a-f]{64}$/u),
      `Address: ${address} (legacy)`,
      "Given address: match (legacy)",
    ];
    /** A copy that lost its trailing = still reads. */
    for (const text of [signature, signature.slice(0, -1)]) {
      const args = { chain: "bitcoin", message, signature: text, address };
      expect((await recovered(args)).split("\n")).toEqual(expected);
    }
    const open = await recovered({ chain: "bitcoin", message, signature });
    expect(open).toMatch(/\nAddress: 1\S+ \(legacy\)$/u);
  });

  it("matches a SegWit address under Electrum's P2PKH header, in any case", async () => {
    const { message, signatures } = bip137Vectors;
    const [, [, p2sh, bip137], [, segwit, , electrum]] = signatures;
    const signature = Uint8Array.fromHex(electrum).toBase64();
    const args = { chain: "bitcoin", message, signature, address: segwit.toUpperCase() };
    expect(await recovered(args)).toContain("Given address: match (segwit)");
    expect(await recovered({ ...args, message: `${message}!` })).toContain(
      "Given address: no match",
    );
    const named = {
      chain: "bitcoin",
      message,
      signature: Uint8Array.fromHex(bip137).toBase64(),
    };
    expect(await recovered({ ...named, address: p2sh })).toContain("match (p2sh)");
    const publicKey = keyAddresses.bitcoin;
    expect(await recovered({ ...named, address: publicKey.segwit })).toContain("no match");
    expect(await recovered({ ...named, address: publicKey.taproot })).toContain("no match");
  });

  it("reads personal_sign, EIP-712 and digests on EVM chains and TRON", async () => {
    const { personalSign, mail, hunt } = evmRecoverTestVectors;
    const { message, signature, address } = personalSign;
    expect(
      await recovered({ chain: "ethereum", message, signature, address: address.toLowerCase() }),
    ).toMatch(/^Address: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266\nGiven address: match$/mu);
    expect(
      await recovered({
        chain: "ethereum",
        typedData: JSON.stringify(mail.typedData),
        signature: mail.signature,
        address: mail.address,
      }),
    ).toBe(
      [
        `EIP-712 digest: ${mail.digest}`,
        `Public key: ${ethereumVectors.publicKey}`,
        `Address: ${mail.address}`,
        "Given address: match",
      ].join("\n"),
    );
    const typedData = JSON.stringify(hunt.typedData);
    expect(
      await recovered({ chain: "base", typedData, signature: hunt.signature, address }),
    ).toContain("Given address: no match");
    const digest = { chain: "ethereum", digest: `0x${mail.digest}`, signature: mail.signature };
    expect(await recovered(digest)).toContain(`Address: ${mail.address}`);
    const [text, , tron] = tronVectors.messages[1];
    const signer = { chain: "tron", message: text, signature: tron, address: tronVectors.address };
    expect(await recovered(signer)).toContain("Given address: match");
    expect(await recovered({ ...digest, chain: "tron" })).toMatch(/\nAddress: T\S+$/u);
  });

  it("reads TIP-712 on tron and refuses its address form on ethereum", async () => {
    const { typedData, digest, signature, address } = tip712Vector;
    const args = { typedData: JSON.stringify(typedData), signature };
    const tron = await recovered({ chain: "tron", ...args, address });
    expect(tron).toContain(`EIP-712 digest: ${digest}`);
    expect(tron).toContain(`Address: ${address}`);
    expect(await failure(recovered({ chain: "ethereum", ...args }))).toContain(
      'unknown type "trcToken"',
    );
  });

  it("takes exactly one input, blanks not counted", async () => {
    const { mail } = evmRecoverTestVectors;
    const typedData = JSON.stringify(mail.typedData);
    const { digest, signature } = mail;
    const blank = { message: "", typedData: "", digest: "", address: "", network: "" };
    const call = (args: Args): Promise<string> =>
      bareAnswer("message_recover", { chain: "ethereum", signature, ...blank, ...args });
    expect(await call({ typedData })).toContain(`Address: ${mail.address}`);
    expect(await call({ digest })).toContain(`Address: ${mail.address}`);
    const [[, , empty]] = ethereumVectors.messages;
    expect(await call({ signature: empty })).toContain(`Address: ${ethereumVectors.address}`);
    const one = "Pass exactly one of message, typedData and digest";
    for (const args of [
      { typedData, digest },
      { message: "x", digest },
    ]) {
      expect(await failure(call(args))).toBe(one);
    }
    expect(await failure(recovered({ chain: "ethereum", signature }))).toBe(one);
  });

  it("refuses what it can't read instead of reporting no match", async () => {
    const { mail } = evmRecoverTestVectors;
    const { message, signature } = core;
    const letter = JSON.stringify({ ...mail.typedData, primaryType: "Letter" });
    const ethereum = { chain: "ethereum", signature: mail.signature };
    for (const [args, error] of [
      [
        { chain: "bitcoin", message, signature, address: "1BoatSLRHtKNngkdXEeobR76b53LETtpyX" },
        "This is no bitcoin address",
      ],
      [{ chain: "ethereum", message, signature }, "65 bytes of r||s||v"],
      [{ chain: "solana", message, signature }, "don't give their signer back"],
      [{ chain: "bitcoin", message, signature: "00".repeat(65) }, "65 bytes of base64"],
      [{ ...ethereum, typedData: "{nope" }, "typedData must be JSON"],
      [{ ...ethereum, typedData: "[1,2]" }, "types, primaryType, domain and message"],
      [{ ...ethereum, typedData: letter }, 'Primary type "Letter" is not one of types'],
      [{ ...ethereum, digest: "00" }, "Invalid arguments at /digest"],
      [
        { chain: "bitcoin", digest: mail.digest, signature: mail.signature },
        "digest takes one of ethereum, base, tron",
      ],
      [
        { chain: "solana", typedData: letter, signature: mail.signature },
        "typedData takes one of ethereum, base, tron",
      ],
      [
        { ...ethereum, digest: mail.digest, signature: `${mail.signature.slice(0, 128)}1d` },
        "v must be 27, 28, 0 or 1",
      ],
    ] as const) {
      expect(await failure(recovered(args))).toContain(error);
    }
  });
});

describe("signatures_bip322_sign and signatures_bip322_verify", () => {
  it.each(["legacy", "p2sh", "segwit", "taproot"] as const)(
    "sign for the %s address and verify it",
    async (addressType) => {
      const args = { message: "disposable", privateKey: KEY, addressType };
      const signed = await answer("bip322_sign", args);
      const [, signature = "", address = ""] =
        /^Signature: (\S+)\nAddress: (\S+) \(/u.exec(signed) ?? [];
      expect(address).toBe(keyAddresses.bitcoin[addressType]);
      const verdict = await answer("bip322_verify", { address, message: "disposable", signature });
      expect(verdict).toMatch(/^Signature is valid/u);
      const testnet = await answer("bip322_sign", { ...args, network: "testnet" });
      expect(testnet).toContain(`Address: ${keyAddresses.bitcoinTestnet[addressType]} (`);
    },
  );

  it("give the verdict with its reason, key and time locks", async () => {
    const { address, message, signature } = bip322Vectors.unprefixed;
    expect(await answer("bip322_verify", { address, message, signature })).toBe(
      "Signature is valid (simple, segwit)\nPublic key: 02c7f12003196442943d8588e01aee840423cc54fc1521526a3b85c2b0cbd58872",
    );
    expect(await answer("bip322_verify", { address, message: "Hello Worlds", signature })).toBe(
      "Signature is invalid (simple, segwit): ECDSA signature does not verify",
    );
    const [legacy] = bip322Vectors.full;
    const timed = { address: legacy.address, message: legacy.message, signature: legacy.signature };
    expect(await answer("bip322_verify", timed)).toMatch(
      /^Signature is valid \(full, legacy\)\nPublic key: 0[23][0-9a-f]{64}\nValid from lock time 2016 and sequence 2016$/u,
    );
    const [multisig] = bip322Vectors.inconclusive;
    const unknown = {
      address: multisig.address,
      message: multisig.message,
      signature: multisig.signature,
    };
    expect(await answer("bip322_verify", unknown)).toBe(
      "Signature is inconclusive (simple, p2wsh): P2WSH scripts need a script interpreter",
    );
  });

  it("refuse what doesn't fit without echoing the key", async () => {
    const sign = { message: "m", privateKey: KEY, addressType: "segwit" };
    const { address, message, signature } = bip322Vectors.unprefixed;
    const [full] = bip322Vectors.full;
    for (const [name, args, error] of [
      ["bip322_sign", { ...sign, compressed: false }, "Only legacy hashes an uncompressed key"],
      ["bip322_sign", { ...sign, addressType: "p2wsh" }, "Invalid arguments at /addressType"],
      ["bip322_sign", { ...sign, privateKey: "00".repeat(32) }, "above zero"],
      [
        "bip322_verify",
        { address, message, signature: "no base64!" },
        "smp, ful or pof, then base64",
      ],
      ["bip322_verify", { address, message, signature: "hello" }, "smp, ful or pof, then base64"],
      ["bip322_verify", { address, message, signature: signature.slice(0, 80) }, "ends early"],
      [
        "bip322_verify",
        { address: full.address, message, signature: full.signature.slice(0, 103) },
        "BIP322 signature ends early",
      ],
      [
        "bip322_verify",
        { address: core.address, message, signature: core.signature.slice(0, -4) },
        "BIP322 signature",
      ],
      [
        "bip322_verify",
        { address, message, signature: core.signature },
        "This is signmessage's base64",
      ],
      ["bip322_verify", { address: "bc1q", message, signature }, "no valid Bitcoin address"],
      ["bip322_verify", { address, message, signature, network: "testnet" }, "unknown property"],
    ] as const) {
      const error_ = await failure(answer(name, args));
      expect(error_).toContain(error);
      expect(error_).not.toContain(KEY);
    }
    const blank = { message: "m", privateKey: KEY, addressType: "taproot", network: "" };
    expect(await bareAnswer("bip322_sign", blank)).toContain(keyAddresses.bitcoin.taproot);
  });

  it("read signmessage's base64 for the P2PKH address it speaks for", async () => {
    const { address = "", message, signature } = core;
    expect(await answer("bip322_verify", { address, message, signature })).toMatch(
      /^Signature is valid \(legacy, legacy\)/u,
    );
  });
});

describe("signatures_openpgp_inspect and signatures_openpgp_verify", () => {
  const { signed, publicKey, fingerprint, subkey } = openpgpVectors.ed25519;

  it("verify a clearsigned message, identity kept apart", async () => {
    expect(await answer("openpgp_verify", { message: signed, publicKey, fingerprint })).toMatch(
      new RegExp(
        `^Signature is valid \\(v4 EdDSALegacy Ed25519Legacy, SHA512\\)\nIdentity: match, .+\nPrimary key: ${fingerprint}\nSigning subkey: ${subkey}\nSigned: \\S+\nTrust: `,
        "u",
      ),
    );
    const altered = signed.replace("Ten words", "Ten wards");
    for (const blank of ["", " "]) {
      expect(
        await bareAnswer("openpgp_verify", { message: altered, publicKey, fingerprint: blank }),
      ).toMatch(
        /^Signature is invalid \(.+\): The text doesn't match what was signed\nIdentity: unchecked/u,
      );
    }
  });

  it("read a key block without letting a user ID forge a line", async () => {
    const { rsa } = openpgpVectors;
    expect(await answer("openpgp_inspect", { armor: rsa.publicKey })).toBe(
      `Primary key: ${rsa.fingerprint} (v4, RSA 3072, created 2026-10-20T11:31:00.000Z, certify, sign)\nUser ID: "RSA Tester <rsa@example.org>"`,
    );
    const text = await answer("openpgp_inspect", { armor: signed });
    expect(text).toMatch(/^Signed text: "/u);
    expect(text.split("\n")).toHaveLength(2);
  });

  it("name what stops a check", async () => {
    const { p256, ed448 } = openpgpVectors;
    for (const [args, error] of [
      [
        { message: signed, publicKey, fingerprint: fingerprint.slice(-16) },
        "Invalid arguments at /fingerprint",
      ],
      [
        { message: signed, publicKey: publicKey.replaceAll("PUBLIC", "PRIVATE") },
        "got a private key block",
      ],
      [{ message: "hello", publicKey }, "BEGIN PGP SIGNED MESSAGE"],
    ] as const) {
      expect(await failure(answer("openpgp_verify", args))).toContain(error);
    }
    expect(
      await answer("openpgp_verify", { message: signed, publicKey: p256.publicKey }),
    ).toContain(`Signed by ${subkey}`);
    expect(
      await answer("openpgp_verify", { message: ed448.signedSha384, publicKey: ed448.publicKey }),
    ).toContain("SHA384 is too short for this key, RFC 9580 asks for at least 512 bits");
  });
});

describe("signatures_secp256k1_nonce_recover", () => {
  const { r, first, second } = reusedNonceVector;
  const signatures = [
    { r, ...first },
    { r, ...second },
  ];
  const publicKey = "03f973a0b87062c389d125d8199e803b832b6ac6bf7867a4f6cd87506060fc4c58";

  it("names the key two signatures give away and keeps its private half", async () => {
    const result = await invokeTool(toolNamed("secp256k1_nonce_recover"), { signatures }, {});
    expect(result.content).toEqual([
      {
        type: "text",
        text: [
          `Recovered the private key of ${publicKey}: both signatures verify under it.`,
          "The key stays out of this answer; recoverReusedNonce from @agntn/signatures/secp256k1 returns it with the nonce.",
        ].join("\n"),
      },
    ]);
    expect(JSON.stringify(result)).not.toContain(reusedNonceVector.privateKey);
    expect(JSON.stringify(result)).not.toContain(reusedNonceVector.nonce);
    expect(await answer("secp256k1_nonce_recover", { signatures, publicKey })).toContain(
      "and it matches publicKey",
    );
    expect(
      await bareAnswer("secp256k1_nonce_recover", { signatures, publicKey: "", type: "" }),
    ).toContain(publicKey);
  });

  it("refuses pairs that leak nothing", async () => {
    const other = knownNonceVectors.asSigned.publicKey;
    for (const [args, error] of [
      [{ signatures: [signatures[0], { ...second, r: "01" }] }, "different r"],
      [{ signatures: [signatures[0], { r, s: second.s, z: first.z }] }, "same digest"],
      [{ signatures, type: "schnorr" }, "x-only public key"],
      [{ signatures, publicKey: other }, "does not match publicKey"],
      [{ signatures: [signatures[0]] }, "Invalid arguments at /signatures"],
      [{ signatures: [signatures[0], { ...signatures[1], k: "1" }] }, "Invalid arguments"],
      [{ signatures, type: "dsa" }, "Invalid arguments at /type"],
    ] as const) {
      expect(await failure(answer("secp256k1_nonce_recover", args))).toContain(error);
    }
  });
});

describe("signatures_secp256k1_known_nonce_recover", () => {
  const { asSigned, flipped } = knownNonceVectors;
  const signature = { r: asSigned.r, s: asSigned.s, z: asSigned.z };

  it("lists both keys the nonce fits, or the one publicKey picks", async () => {
    const open = await invokeTool(
      toolNamed("secp256k1_known_nonce_recover"),
      { signature, nonce: `0x${asSigned.nonce}` },
      {},
    );
    expect(open.content).toEqual([
      {
        type: "text",
        text: [
          "The nonce gives r. The signature verifies under:",
          `${asSigned.publicKey} if the nonce signed s as given`,
          "02e542fcc8f5539fcb3f6f7ff22c16419c9f84824903db3b3d6cf36f77ddfd8afe if the nonce signed n - s and s was flipped afterwards",
          "Pass publicKey to settle which one signed.",
          "The key stays out of this answer; recoverKnownNonce from @agntn/signatures/secp256k1 returns it.",
        ].join("\n"),
      },
    ]);
    expect(JSON.stringify(open)).not.toContain(asSigned.privateKey);
    const settled = await answer("secp256k1_known_nonce_recover", {
      signature: { r: flipped.r, s: flipped.s, z: flipped.z },
      nonce: flipped.nonce,
      publicKey: flipped.publicKey,
    });
    expect(settled).toMatch(
      new RegExp(
        `^Recovered the private key of ${flipped.publicKey}, which matches publicKey`,
        "u",
      ),
    );
  });

  it("refuses a nonce that isn't the signature's, without echoing it", async () => {
    const { nonce } = asSigned;
    for (const [args, error] of [
      [{ signature, nonce: flipped.nonce }, "The nonce does not give r"],
      [{ signature, nonce: "0" }, "from 1 to the curve order minus 1"],
      [{ signature, nonce, publicKey: flipped.publicKey }, "Neither key the nonce gives matches"],
      [{ signature }, "nonce"],
      [{ signature: { ...signature, k: "1" }, nonce }, "Invalid arguments"],
      [{ signature, nonce, publicKey: "00".repeat(32) }, "Invalid arguments"],
    ] as const) {
      const message = await failure(answer("secp256k1_known_nonce_recover", args));
      expect(message).toContain(error);
      expect(message).not.toContain(nonce);
    }
  });
});

describe("executors without a schema in front", () => {
  it("name the argument and never repeat its value", async () => {
    const secret = "correct horse battery staple";
    const sign = { chain: "bitcoin", message: "m", privateKey: KEY_ONE };
    const verify = { chain: "bitcoin", message: "m", signature: core.signature };
    for (const [name, args, argument] of [
      ["message_sign", { ...sign, privateKey: secret }, "privateKey"],
      ["message_sign", { ...sign, privateKey: 7 }, "privateKey"],
      ["message_sign", { ...sign, addressType: secret }, "addressType"],
      ["message_sign", { ...sign, scheme: secret }, "scheme"],
      ["message_sign", { ...sign, compressed: secret }, "compressed"],
      ["message_sign", { ...sign, account: secret }, "account"],
      ["message_verify", { ...verify, publicKey: 7 }, "publicKey"],
      ["message_verify", { ...verify, publicKey: secret }, "public key"],
      ["message_verify", { ...verify, address: secret }, "bitcoin address"],
      ["message_verify", { ...verify, signature: secret, address: core.address }, "signature"],
      ["message_recover", { ...verify, network: secret }, "network"],
      ["bip322_sign", { ...sign, addressType: undefined }, "addressType"],
      ["bip322_verify", { address: core.address, message: 7, signature: "AA==" }, "message"],
      ["openpgp_inspect", { armor: secret }, "BEGIN PGP"],
      ["openpgp_inspect", {}, "armor"],
      ["secp256k1_nonce_recover", { signatures: secret }, "signatures"],
      ["secp256k1_known_nonce_recover", { signature: { r: secret }, nonce: "1" }, "signature.r"],
    ] as const) {
      const message = await failure(bareAnswer(name, args));
      expect(message, `${name} ${argument}`).toContain(argument);
      expect(message, name).not.toContain("horse");
    }
  });

  it("cap what they read", async () => {
    const long = "A".repeat(300_000);
    const verify = { chain: "bitcoin", message: "m", address: core.address };
    for (const [name, args] of [
      ["message_verify", { ...verify, signature: long }],
      ["message_verify", { ...verify, signature: core.signature, address: long }],
      ["message_recover", { chain: "ethereum", typedData: long, signature: "00" }],
      ["openpgp_inspect", { armor: long }],
      ["openpgp_verify", { message: long, publicKey: "x" }],
      ["bip322_verify", { ...verify, signature: long }],
    ] as const) {
      expect(await failure(bareAnswer(name, args)), name).toContain("must not exceed");
    }
  });
});
