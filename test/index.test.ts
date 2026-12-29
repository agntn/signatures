import { readdirSync } from "node:fs";
import { describe, expect, it } from "vite-plus/test";
import pkg from "../package.json" with { type: "json" };
import * as bip322 from "../src/bip322.ts";
import * as eip712 from "../src/eip712.ts";
import {
  SignatureFormat,
  chains,
  create,
  formats,
  has,
  recover,
  register,
  resolve,
  sign,
  verify,
  version,
  type Signable,
  type SignOptions,
  type VerifyOptions,
} from "../src/index.ts";
import { bip322Vectors } from "./fixtures/bip322.ts";
import { evmRecoverTestVectors } from "./fixtures/eip712.ts";
import {
  KEY,
  bip137Vectors,
  cosmosVector,
  ed25519Vectors,
  ethereumVectors,
  keyAddresses,
  stellarVectors,
  tronVectors,
  xrplVectors,
} from "./fixtures/messages.ts";

const privateKey = Uint8Array.fromHex(KEY);

/** The chains `signMessage` of @agntn/keys 0.9.3 signs for; none of them may get lost here. */
const KEYS_CHAINS = [
  "aptos",
  "base",
  "bitcoin",
  "bitcoincash",
  "bitcoingold",
  "bitcoinsv",
  "cardano",
  "cosmos",
  "dash",
  "decred",
  "dogecoin",
  "ecash",
  "ethereum",
  "litecoin",
  "monero",
  "near",
  "pepecoin",
  "polkadot",
  "solana",
  "stellar",
  "sui",
  "ton",
  "tron",
  "xrpl",
  "zcash",
];

describe("registry", () => {
  it("covers every chain keys signed messages for", () => {
    expect(chains()).toEqual(KEYS_CHAINS);
  });

  it("registers each class in src/formats under its file name", () => {
    const files = readdirSync(new URL("../src/formats", import.meta.url))
      .map((file) => file.replace(/\.ts$/u, ""))
      .filter((file) => file !== "index");
    expect(formats().toSorted()).toEqual(files.toSorted());
    for (const name of files) {
      expect(create(name).info().name).toBe(name);
      expect(create(name)).toBe(create(name));
    }
  });

  it("knows its own keys only", () => {
    expect(has("eip191")).toBe(true);
    for (const name of ["toString", "EIP191", "", "__proto__"]) {
      expect(has(name)).toBe(false);
      expect(() => create(name)).toThrow(RangeError);
    }
    expect(() => create("eip-191")).toThrow('Unknown format "eip-191". Supported: bip137, bip322');
    expect(() => resolve({ chain: "constructor", message: "m" })).toThrow(
      'Unknown chain "constructor". Supported: aptos, base',
    );
  });

  it("picks the format by chain, input and signature", () => {
    const { typedData } = evmRecoverTestVectors.mail;
    const picked = (query: Parameters<typeof resolve>[0]): string => resolve(query).info().name;
    expect(picked({ chain: "bitcoin", message: "m" })).toBe("bip137");
    expect(picked({ chain: "ethereum", message: "m" })).toBe("eip191");
    expect(picked({ chain: "tron", message: "m" })).toBe("tip191");
    for (const chain of ["ethereum", "base", "tron"]) {
      expect(picked({ chain, message: typedData })).toBe("eip712");
    }
    expect(() => resolve({ chain: "solana", message: typedData })).toThrow(
      new TypeError("solana signs no typed data"),
    );
    const signature = bip322.sign("m", { privateKey, addressType: "taproot" });
    for (const text of [signature, signature.slice(3), signature.slice(0, 40), "pofAAAA"]) {
      expect(picked({ chain: "bitcoin", message: "m", signature: text })).toBe("bip322");
    }
    const core = sign("m", { chain: "bitcoin", privateKey });
    for (const text of [core, core.slice(0, 60), "nonsense", ""]) {
      expect(picked({ chain: "bitcoin", message: "m", signature: text })).toBe("bip137");
    }
    expect(picked({ chain: "litecoin", message: "m", signature })).toBe("bip137");
  });

  it("takes a format of the caller's own", () => {
    class Reversed extends SignatureFormat {
      static readonly key = "reversed";
      static readonly chains: readonly string[] = ["mirror"];
      protected readonly about = {
        label: "Reversed text",
        recoverable: false,
        signOptions: [],
        verifyOptions: [],
      };
      assertSignature(signature: string): void {
        if (signature === "") throw new TypeError("Empty signature");
      }
      protected publicKeyWith(options: SignOptions): string {
        return options.privateKey.toHex();
      }
      protected signWith(message: Signable): string {
        if (typeof message !== "string") throw new TypeError("Only text reads backwards");
        return message.split("").toReversed().join("");
      }
      protected verifyWith(message: Signable, options: VerifyOptions): boolean {
        return options.signature === this.signWith(message);
      }
    }
    register(Reversed);
    expect(formats().at(-1)).toBe("reversed");
    expect(chains()).toContain("mirror");
    expect(sign("abc", { chain: "mirror", privateKey })).toBe("cba");
    expect(verify("abc", { chain: "mirror", signature: "cba", address: "any" })).toBe(true);
    expect(() => recover("abc", { chain: "mirror", signature: "cba" })).toThrow(
      "Reversed text signatures don't give their signer back",
    );
  });
});

describe("sign, verify and recover by chain", () => {
  it("prints what the wallets of each chain print", () => {
    const [message, , signature] = ethereumVectors.messages[1];
    for (const chain of ["ethereum", "base"]) {
      expect(sign(message, { chain, privateKey })).toBe(signature);
      expect(verify(message, { chain, signature, address: ethereumVectors.address })).toBe(true);
    }
    const cosmos = { chain: "cosmos", privateKey: Uint8Array.fromHex(cosmosVector.privateKey) };
    expect(sign(cosmosVector.message, cosmos)).toBe(cosmosVector.signature);
    const xrpl = xrplVectors.ed25519;
    expect(
      sign(xrplVectors.message, {
        chain: "xrpl",
        privateKey: Uint8Array.fromHex(xrpl.privateKey),
        scheme: "ed25519",
      }),
    ).toBe(xrpl.signature);
  });

  it("verifies by address where the chain allows it", () => {
    const { solana, near } = ed25519Vectors;
    expect(verify(solana.message, { chain: "solana", ...pick(solana) })).toBe(true);
    expect(verify(near.message, { chain: "near", ...pick(near) })).toBe(true);
    const [[message, , signature]] = stellarVectors.messages;
    const { address } = stellarVectors;
    expect(verify(message, { chain: "stellar", signature, address })).toBe(true);
    const [[text, , tron]] = tronVectors.messages;
    expect(verify(text, { chain: "tron", signature: tron, address: tronVectors.address })).toBe(
      true,
    );
    expect(() => verify("m", { chain: "aptos", signature, address: "0x1" })).toThrow(
      "pass publicKey",
    );
  });

  it("takes both Bitcoin formats without being told which", () => {
    const { taproot, segwit } = keyAddresses.bitcoin;
    const bip = sign("m", {
      chain: "bitcoin",
      format: "bip322",
      privateKey,
      addressType: "taproot",
    });
    expect(bip).toMatch(/^smp/u);
    expect(verify("m", { chain: "bitcoin", signature: bip, address: taproot })).toBe(true);
    expect(verify("m", { chain: "bitcoin", signature: bip, address: segwit })).toBe(false);
    expect(() => verify("m", { chain: "bitcoin", signature: bip, publicKey: "02" })).toThrow(
      "BIP322 signs for an address, so pass address, not publicKey",
    );
    const { message, signatures } = bip137Vectors;
    const [, , [, address, header]] = signatures;
    const signature = Uint8Array.fromHex(header).toBase64();
    expect(verify(message, { chain: "bitcoin", signature, address })).toBe(true);
    expect(() => verify(message, { chain: "bitcoin", signature: "pofAAAA", address })).toThrow(
      "BIP322 can't settle this one here: Proof of funds PSBTs are not read",
    );
  });

  it("recovers the signer where the signature tells", () => {
    const { mail } = evmRecoverTestVectors;
    expect(recover(mail.typedData, { chain: "ethereum", signature: mail.signature }).address).toBe(
      mail.address,
    );
    expect(sign(mail.typedData, { chain: "ethereum", privateKey })).toBe(
      eip712.sign(mail.typedData, { privateKey }),
    );
    const signature = sign("m", { chain: "litecoin", privateKey });
    expect(recover("m", { chain: "litecoin", signature, network: "testnet" }).address).toMatch(
      /^[mn]/u,
    );
    for (const [chain, label] of [
      ["solana", "Raw Ed25519"],
      ["monero", "Monero message"],
      ["xrpl", "XRP Ledger message"],
    ] as const) {
      expect(() => recover("m", { chain, signature: "00" })).toThrow(
        `${label} signatures don't give their signer back`,
      );
    }
  });

  it("gives the public key verify takes, for options sign takes", () => {
    const { ed25519: edwards } = xrplVectors;
    const seed = Uint8Array.fromHex(edwards.privateKey);
    const key = create("xrpl").publicKey({ privateKey: seed, scheme: "ed25519" });
    expect(key).toBe(edwards.publicKey.toLowerCase());
    for (const [name, options, error] of [
      ["sui", { privateKey, scheme: "secp256r1" }, 'not "secp256r1"'],
      ["xrpl", { privateKey, scheme: "sr25519" }, 'not "sr25519"'],
      ["polkadot", { privateKey, scheme: "ecdsa" }, 'not "ecdsa"'],
      ["adr036", { privateKey, scheme: "ed25519" }, 'not "ed25519"'],
      ["monero", { privateKey, adressIndex: 3 }, 'takes no "adressIndex"'],
      ["bip137", { privateKey, addressType: "segwit", compressed: false }, "Only legacy hashes"],
      ["bip322", { privateKey, addressType: "taproot", compressed: false }, "Only legacy hashes"],
      ["eip191", { privateKey: "00".repeat(32) }, "privateKey takes raw bytes"],
      ["eip191", {}, "Pass the private key as bytes"],
    ] as const) {
      const format = create(name);
      expect(() => {
        Reflect.apply(format.publicKey.bind(format), undefined, [options]);
      }, name).toThrow(error);
    }
  });

  it("refuses a chain the format isn't used on, and a network off the Bitcoin family", () => {
    const { mail } = evmRecoverTestVectors;
    expect(() => create("eip191").sign("m", { privateKey, chain: "bitcoin" })).toThrow(
      new RangeError('EIP-191 isn\'t how "bitcoin" signs, only ethereum, base'),
    );
    const { publicKey, signature } = ed25519Vectors.solana;
    expect(() =>
      create("ed25519").verify("m", { publicKey, signature, chain: "ethereum" }),
    ).toThrow(RangeError);
    const typed = { signature: mail.signature, chain: "tron" };
    expect(recover(mail.typedData, typed).address).toMatch(/^T/u);
    expect(() => verify(mail.typedData, { ...typed, address: mail.address })).toThrow(
      "A TRON address",
    );
    expect(() =>
      recover(mail.typedData, { ...typed, chain: "ethereum", network: "testnet" }),
    ).toThrow('takes no "network" here');
  });

  it("names a cut full signature once and the transaction in the verdict", () => {
    const [{ message, address, signature }] = bip322Vectors.full;
    const cut = signature.slice(0, 103);
    let refusal: unknown;
    try {
      create("bip322").assertSignature(cut);
    } catch (error) {
      refusal = error;
    }
    expect(refusal).toBeInstanceOf(TypeError);
    expect(refusal).toMatchObject({ message: "BIP322 signature ends early" });
    expect(refusal).not.toHaveProperty("cause");
    expect(bip322.verify(message, { signature: cut, address })).toMatchObject({
      state: "invalid",
      reason: "Transaction ends early",
    });
  });

  it("throws for a BIP322 signature that holds only from some time on", () => {
    const [timed] = bip322Vectors.full;
    const { message, signature, address } = timed;
    expect(() => verify(message, { chain: "bitcoin", signature, address })).toThrow(
      "holds only from lock time 2016 and sequence 2016",
    );
  });

  it("refuses a setting the format would drop in silence", () => {
    expect(() => sign("m", { chain: "ethereum", privateKey, addressType: "segwit" })).toThrow(
      'EIP-191 takes no "addressType" here, only privateKey, chain',
    );
    expect(() => sign("m", { chain: "monero", privateKey, prefix: "osmo" })).toThrow(TypeError);
    const signature = sign("m", { chain: "ethereum", privateKey });
    const { address } = ethereumVectors;
    expect(() => verify("m", { chain: "ethereum", signature, address, scheme: "x" })).toThrow(
      'EIP-191 takes no "scheme" here',
    );
    const unset = { chain: "ethereum", privateKey, addressType: undefined, scheme: undefined };
    expect(sign("m", unset)).toBe(signature);
  });

  it("names what is missing from a call", () => {
    for (const [args, error] of [
      [["m"], "privateKey"],
      [["m", { privateKey }], "Name the chain"],
      [["m", { chain: "ethereum", privateKey: KEY }], "privateKey takes raw bytes"],
      [["m", { chain: "ethereum", format: "bip137", privateKey }], "signs nothing in bip137"],
    ] as const) {
      expect(() => {
        Reflect.apply(sign, undefined, args);
      }).toThrow(args.length === 1 ? TypeError : error);
    }
  });
});

describe("package", () => {
  it("exports its version", () => {
    expect(version).toBe(pkg.version);
  });
});

/* The signature and the address of a vector. */
function pick(vector: Readonly<{ signature: string; address: string }>): {
  signature: string;
  address: string;
} {
  return { signature: vector.signature, address: vector.address };
}
