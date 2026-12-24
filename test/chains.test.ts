import { subtractScalars } from "@agntn/curves/secp256k1";
import { base58 } from "@agntn/encodings/base58";
import { blake2b } from "@agntn/hashes/blake2b";
import { describe, expect, it } from "vite-plus/test";
import * as adr036 from "../src/adr036.ts";
import * as ed25519 from "../src/ed25519.ts";
import * as polkadot from "../src/polkadot.ts";
import * as sep53 from "../src/sep53.ts";
import * as sui from "../src/sui.ts";
import * as xrpl from "../src/xrpl.ts";
import {
  KEY_ONE,
  cosmosVector,
  ed25519Vectors,
  injectiveVector,
  polkadotVectors,
  stellarVectors,
  suiVectors,
  xrplVectors,
} from "./fixtures/messages.ts";

const bytes = (hex: string): Uint8Array => Uint8Array.fromHex(hex);
const keyOne = bytes(KEY_ONE);

describe("adr036", () => {
  const { privateKey, publicKey, address, osmosisAddress, message, signature } = cosmosVector;

  it("signs what Keplr's signArbitrary signs, in hex", () => {
    expect(adr036.sign(message, { privateKey: bytes(privateKey) })).toBe(signature);
    expect(adr036.verify(message, { signature, publicKey })).toBe(true);
    expect(adr036.verify(message, { signature: bytes(signature).toBase64(), publicKey })).toBe(
      true,
    );
    expect(adr036.verify(`${message}!`, { signature, publicKey })).toBe(false);
  });

  it("settles the signer from the address, prefix included", () => {
    expect(adr036.verify(message, { signature, address })).toBe(true);
    expect(adr036.verify(message, { signature, address: address.toUpperCase() })).toBe(true);
    /** The sign doc names the signer, so the same key under osmo signs other bytes. */
    expect(adr036.verify(message, { signature, address: osmosisAddress })).toBe(false);
    const osmosis = adr036.sign(message, { privateKey: bytes(privateKey), prefix: "osmo" });
    expect(adr036.verify(message, { signature: osmosis, address: osmosisAddress })).toBe(true);
    expect(adr036.verify(message, { signature: osmosis, publicKey, prefix: "osmo" })).toBe(true);
    expect(adr036.verify(message, { signature: osmosis, publicKey })).toBe(false);
  });

  it("hashes the doc for a named signer and refuses what it can't read", () => {
    expect(adr036.hash(message, { signer: address })).toHaveLength(32);
    const high = signature.slice(0, 64) + subtractScalars(0n, signature.slice(64));
    expect(adr036.verify(message, { signature: high, address })).toBe(false);
    expect(adr036.verify(message, { signature: "00", publicKey })).toBe(false);
    /** 32 bytes under a Cosmos prefix are a contract, which signs nothing. */
    const contract = "cosmos1qypqxpq9qcrsszg2pvxq6rs0zqg3yyc5z5tpwxqergd3c8g7rusqqlvp8l";
    expect(() => adr036.verify(message, { signature, address: contract })).toThrow(RangeError);
    expect(() => adr036.sign(message, { privateKey: keyOne, prefix: "OSMO" })).toThrow(RangeError);
    expect(() => {
      Reflect.apply(adr036.verify, undefined, [message, { signature, address, prefix: "osmo" }]);
    }).toThrow("An address carries its own prefix");
  });
});

describe("sep53", () => {
  const { publicKey, address, muxedAddress, messages } = stellarVectors;

  it.each(messages)("hashes and signs %j as the Stellar SDK does", (message, digest, signature) => {
    expect(sep53.hash(message).toHex()).toBe(digest);
    expect(sep53.sign(message, { privateKey: keyOne })).toBe(signature);
    expect(sep53.verify(message, { signature, publicKey })).toBe(true);
    expect(sep53.verify(message, { signature, address })).toBe(true);
    expect(sep53.verify(`${message}!`, { signature, address })).toBe(false);
  });

  it("refuses an address that is no account or fails its checksum", () => {
    const [[message, , signature]] = messages;
    for (const form of [muxedAddress, `${address.slice(0, -1)}B`, address.toLowerCase(), ""]) {
      expect(() => sep53.verify(message, { signature, address: form })).toThrow(RangeError);
    }
  });
});

describe("adr036 on chains with Ethereum accounts", () => {
  const { publicKey, address, message, signature } = injectiveVector;
  const privateKey = bytes(injectiveVector.privateKey);
  const scheme = "ethsecp256k1";

  it("signs what Keplr signs for Injective, when told the scheme", () => {
    const signed = adr036.sign(message, { privateKey, prefix: "inj", scheme });
    expect(bytes(signed).toBase64()).toBe(signature);
    expect(adr036.sign(message, { privateKey, prefix: "inj" })).not.toBe(signed);
    expect(() => {
      Reflect.apply(adr036.sign, undefined, [message, { privateKey, scheme: "ed25519" }]);
    }).toThrow("secp256k1 or ethsecp256k1");
  });

  it("checks either scheme without being told", () => {
    expect(adr036.verify(message, { signature, address })).toBe(true);
    expect(adr036.verify(message, { signature, publicKey, prefix: "inj" })).toBe(true);
    expect(adr036.verify(message, { signature, publicKey })).toBe(false);
    expect(adr036.verify(`${message}!`, { signature, address })).toBe(false);
    const usual = adr036.sign(message, { privateKey, prefix: "inj" });
    expect(adr036.verify(message, { signature: usual, address })).toBe(false);
    expect(adr036.verify(message, { signature: usual, publicKey, prefix: "inj" })).toBe(true);
  });

  it("refuses an address with a character that only lowercases to ASCII", () => {
    const kelvin = address.toUpperCase().replace("K", "\u212A");
    expect(adr036.verify(message, { signature, address: address.toUpperCase() })).toBe(true);
    expect(() => adr036.verify(message, { signature, address: kelvin })).toThrow(RangeError);
  });
});

describe("sui", () => {
  /* The SDK serializes a signature as the flag, the bytes and the public key. */
  const serialized = (flag: number, signature: string, publicKey: string): string =>
    Uint8Array.of(flag, ...bytes(signature), ...bytes(publicKey)).toBase64();

  it.each(suiVectors.messages)("signs %j as the Sui SDK does", (...vector) => {
    const [message, digest, ed, secp] = vector;
    expect(sui.hash(message).toHex()).toBe(digest);
    const cases = [
      ["ed25519", 0, ed],
      ["secp256k1", 1, secp],
    ] as const;
    for (const [scheme, flag, bare] of cases) {
      const { publicKey, address } = suiVectors[scheme];
      const signature = serialized(flag, bare, publicKey);
      expect(sui.sign(message, { privateKey: keyOne, scheme })).toBe(signature);
      expect(sui.verify(message, { signature, address })).toBe(true);
      expect(sui.verify(message, { signature, publicKey })).toBe(true);
      expect(sui.verify(message, { signature: bare, publicKey })).toBe(true);
      expect(sui.verify(`${message}!`, { signature, address })).toBe(false);
    }
  });

  it("never takes a signature for a key it doesn't carry", () => {
    const [[message, , ed]] = suiVectors.messages;
    const { ed25519: one, secp256k1: two } = suiVectors;
    const signature = serialized(0, ed, one.publicKey);
    expect(sui.verify(message, { signature, address: two.address })).toBe(false);
    expect(sui.verify(message, { signature, publicKey: two.publicKey })).toBe(false);
    /** The other curve's flag over the same key bytes is another account, and too short a key. */
    expect(
      sui.verify(message, { signature: serialized(1, ed, one.publicKey), address: one.address }),
    ).toBe(false);
  });

  it("throws where the answer is out of reach instead of saying invalid", () => {
    const [[message, , ed]] = suiVectors.messages;
    const { address } = suiVectors.ed25519;
    expect(() => sui.verify(message, { signature: ed, address })).toThrow("pass publicKey");
    for (const [flag, name] of [
      [2, "secp256r1"],
      [3, "multisig"],
      [5, "zkLogin"],
      [6, "passkey"],
    ] as const) {
      const signature = Uint8Array.of(flag, ...new Uint8Array(100)).toBase64();
      expect(() => sui.verify(message, { signature, address })).toThrow(name);
    }
    expect(sui.verify(message, { signature: "AAAA", address })).toBe(false);
    expect(() => sui.verify(message, { signature: ed, address: "sui.sui" })).toThrow(RangeError);
  });

  it("reads an address without its leading zeros", () => {
    const [[message, , ed]] = suiVectors.messages;
    const signature = serialized(0, ed, suiVectors.ed25519.publicKey);
    expect(sui.verify(message, { signature, address: "0x2" })).toBe(false);
  });
});

describe("polkadot", () => {
  const { privateKey, message, alice } = polkadotVectors;

  it("signs ed25519 as the polkadot.js keyring does, wrapped once", () => {
    const { publicKey, signature } = polkadotVectors.ed25519;
    const options = { privateKey: bytes(privateKey), scheme: "ed25519" } as const;
    expect(polkadot.sign(message, options)).toBe(`0x${signature}`);
    expect(polkadot.sign(`<Bytes>${message}</Bytes>`, options)).toBe(`0x${signature}`);
    expect(polkadot.verify(message, { signature, publicKey })).toBe(true);
  });

  it.each(["ed25519", "sr25519"] as const)(
    "accepts %s over the wrapped and raw message",
    (scheme) => {
      const { publicKey, signature, rawSignature } = polkadotVectors[scheme];
      for (const form of [signature, rawSignature]) {
        expect(polkadot.verify(message, { signature: form, publicKey })).toBe(true);
        expect(polkadot.verify(message, { signature: form, publicKey, scheme })).toBe(true);
        expect(polkadot.verify(`${message}!`, { signature: form, publicKey })).toBe(false);
      }
      const other = scheme === "ed25519" ? "sr25519" : "ed25519";
      expect(polkadot.verify(message, { signature, publicKey, scheme: other })).toBe(false);
    },
  );

  it("reads the key out of an SS58 address of any network", () => {
    const { addresses, signature } = polkadotVectors.ed25519;
    for (const address of addresses) {
      expect(polkadot.verify(message, { signature, address })).toBe(true);
      expect(polkadot.verify(message, { signature, address: alice.address })).toBe(false);
      expect(() => polkadot.verify(message, { signature, address: address.slice(1) })).toThrow(
        RangeError,
      );
    }
  });

  it("refuses the network prefixes SS58 keeps in reserve", () => {
    const { publicKey, signature } = polkadotVectors.ed25519;
    for (const prefix of [46, 47]) {
      const body = Uint8Array.of(prefix, ...bytes(publicKey));
      const context = new TextEncoder().encode("SS58PRE");
      const checksum = blake2b(Uint8Array.of(...context, ...body), 64).subarray(0, 2);
      const address = base58.encode(Uint8Array.of(...body, ...checksum));
      expect(() => polkadot.verify(message, { signature, address })).toThrow("A Polkadot address");
    }
  });

  it("reads a signature behind the number of its curve, as withType writes it", () => {
    const { ed25519: edwards, sr25519: schnorrkel } = polkadotVectors;
    const typed = `00${edwards.signature}`;
    expect(polkadot.verify(message, { signature: typed, publicKey: edwards.publicKey })).toBe(true);
    const { publicKey } = schnorrkel;
    expect(polkadot.verify(message, { signature: schnorrkel.typed, publicKey })).toBe(true);
    const wrong = `01${edwards.signature}`;
    expect(polkadot.verify(message, { signature: wrong, publicKey: edwards.publicKey })).toBe(
      false,
    );
  });

  it("checks an ecdsa account, whose address is the hash of its key", () => {
    const { publicKey, address, signature } = polkadotVectors.ecdsa;
    for (const text of [signature, `02${signature}`]) {
      expect(polkadot.verify(message, { signature: text, address })).toBe(true);
      expect(polkadot.verify(message, { signature: text, publicKey })).toBe(true);
      expect(polkadot.verify(message, { signature: text, address, scheme: "ecdsa" })).toBe(true);
      expect(polkadot.verify(message, { signature: text, address, scheme: "sr25519" })).toBe(false);
      expect(polkadot.verify(`${message}!`, { signature: text, address })).toBe(false);
      expect(polkadot.verify(message, { signature: text, address: alice.address })).toBe(false);
    }
    for (const recovery of ["01", "1b", "ff"]) {
      const other = signature.slice(0, 128) + recovery;
      expect(polkadot.verify(message, { signature: other, address })).toBe(false);
    }
  });

  it("wraps and unwraps as polkadot.js does", () => {
    const { ethereum, inner, ed25519: edwards } = polkadotVectors;
    const { publicKey } = edwards;
    const signed = polkadot.sign(ethereum.message, {
      privateKey: bytes(privateKey),
      scheme: "ed25519",
    });
    expect(signed).toBe(`0x${ethereum.signature}`);
    expect(polkadot.verify(ethereum.message, { ...ethereum, publicKey })).toBe(true);
    const wrapped = "<Bytes>inner</Bytes>";
    expect(polkadot.verify(wrapped, { signature: inner, publicKey })).toBe(true);
    expect(polkadot.verify("<Bytes>inner", { signature: inner, publicKey })).toBe(false);
  });

  it("signs sr25519 with a mini secret or the whole secret, never twice the same", () => {
    const { publicKey, secret } = polkadotVectors.sr25519;
    for (const key of [privateKey, secret]) {
      const [first, second] = [0, 1].map(() => polkadot.sign(message, { privateKey: bytes(key) }));
      expect(first).not.toBe(second);
      for (const signature of [first ?? "", second ?? ""]) {
        expect(polkadot.verify(message, { signature, publicKey, scheme: "sr25519" })).toBe(true);
      }
    }
    const signature = polkadot.sign(message, { privateKey: bytes(alice.seed) });
    expect(polkadot.verify(message, { signature, address: alice.address })).toBe(true);
    expect(() => polkadot.sign(message, { privateKey: bytes(secret), scheme: "ed25519" })).toThrow(
      "ed25519 takes the 32-byte seed",
    );
    expect(() => {
      Reflect.apply(polkadot.sign, undefined, [message, { privateKey: keyOne, scheme: "ecdsa" }]);
    }).toThrow("sr25519 or ed25519");
    expect(() => {
      Reflect.apply(polkadot.verify, undefined, [
        message,
        { signature, address: alice.address, scheme: "secp256k1" },
      ]);
    }).toThrow("sr25519, ed25519 or ecdsa");
  });
});

describe("xrpl", () => {
  const { message } = xrplVectors;

  it.each(["secp256k1", "ed25519"] as const)("signs %s as ripple-keypairs does", (scheme) => {
    const { privateKey, publicKey, signature } = xrplVectors[scheme];
    expect(xrpl.sign(message, { privateKey: bytes(privateKey), scheme })).toBe(signature);
    expect(xrpl.verify(message, { signature, publicKey })).toBe(true);
    expect(xrpl.verify(message, { signature: signature.toUpperCase(), publicKey })).toBe(true);
    expect(xrpl.verify(`${message}!`, { signature, publicKey })).toBe(false);
  });

  it("settles an address on secp256k1 and asks for the key on ed25519", () => {
    const { signature, address } = xrplVectors.secp256k1;
    const edwards = xrplVectors.ed25519;
    expect(xrpl.verify(message, { signature, address })).toBe(true);
    expect(xrpl.verify(`${message}!`, { signature, address })).toBe(false);
    expect(xrpl.verify(message, { signature, address: edwards.address })).toBe(false);
    expect(() =>
      xrpl.verify(message, { signature: edwards.signature, address: edwards.address }),
    ).toThrow("pass publicKey");
    for (const other of [address.slice(0, -1), address.toLowerCase(), "", "x".repeat(5000)]) {
      expect(() => xrpl.verify(message, { signature, address: other })).toThrow(RangeError);
    }
  });

  it("takes an ed25519 key without its ED byte, and no signature of the other curve", () => {
    const { secp256k1, ed25519: edwards } = xrplVectors;
    const publicKey = edwards.publicKey.slice(2);
    expect(xrpl.verify(message, { signature: edwards.signature, publicKey })).toBe(true);
    expect(xrpl.verify(message, { signature: secp256k1.signature, publicKey })).toBe(false);
    expect(
      xrpl.verify(message, { signature: edwards.signature, publicKey: secp256k1.publicKey }),
    ).toBe(false);
  });

  it("reads strict DER only", () => {
    const { publicKey, signature } = xrplVectors.secp256k1;
    for (const loose of [
      `${signature}00`,
      signature.replace(/^3044/u, "3045"),
      "3006020101020101",
    ]) {
      expect(xrpl.verify(message, { signature: loose, publicKey })).toBe(false);
    }
    expect(() => xrpl.verify(message, { signature, publicKey: "00" })).toThrow();
  });
});

describe("ed25519", () => {
  it.each(["solana", "near", "ton"] as const)("signs the bare bytes on %s", (chain) => {
    const { privateKey, publicKey, message, signature } = ed25519Vectors[chain];
    expect(ed25519.sign(message, { privateKey: bytes(privateKey) })).toBe(signature);
    expect(ed25519.verify(message, { signature, publicKey })).toBe(true);
    expect(ed25519.verify(`${message}!`, { signature, publicKey })).toBe(false);
  });

  it("reads the key out of Solana and implicit NEAR addresses", () => {
    for (const chain of ["solana", "near"] as const) {
      const { message, signature, address } = ed25519Vectors[chain];
      expect(ed25519.verify(message, { signature, address, chain })).toBe(true);
      expect(ed25519.verify(`${message}!`, { signature, address, chain })).toBe(false);
    }
    const { message, signature, prefixedKey } = ed25519Vectors.near;
    expect(ed25519.verify(message, { signature, publicKey: prefixedKey })).toBe(true);
  });

  it("asks for the key where the address only hashes it", () => {
    const { message, signature, address } = ed25519Vectors.ton;
    for (const chain of ["ton", "aptos", "cardano"] as const) {
      expect(() => ed25519.verify(message, { signature, address, chain })).toThrow(
        "pass publicKey",
      );
    }
    expect(() => ed25519.verify(message, { signature, address })).toThrow("Name the chain");
  });

  it("asks for the key of a named NEAR account, and refuses what is no account", () => {
    const { message, signature } = ed25519Vectors.near;
    const verify = (address: string) =>
      ed25519.verify(message, { signature, address, chain: "near" });
    for (const name of ["alice.near", "a-b_c.d1", `0x${"ab".repeat(20)}`, "ab".repeat(31)]) {
      expect(() => verify(name), name).toThrow(TypeError);
      expect(() => verify(name), name).toThrow("so pass publicKey");
    }
    for (const text of ["Alice.near", "a", "a..b", "-a", "a".repeat(65), "ab".repeat(32) + " "]) {
      expect(() => verify(text), text).toThrow(RangeError);
    }
  });

  it("refuses keys of small order, under which one signature holds for any message", () => {
    const signature = `01${"00".repeat(63)}`;
    const zero = "00".repeat(32);
    const stellar = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
    const polkadotZero = "111111111111111111111111111111111HC1";
    for (const message of ["one", "another", "a third"]) {
      const system = { signature, address: "1".repeat(32), chain: "solana" } as const;
      expect(ed25519.verify(message, system)).toBe(false);
      expect(ed25519.verify(message, { signature, address: zero, chain: "near" })).toBe(false);
      expect(ed25519.verify(message, { signature, publicKey: zero })).toBe(false);
      expect(sep53.verify(message, { signature, address: stellar })).toBe(false);
      expect(xrpl.verify(message, { signature, publicKey: `ed${zero}` })).toBe(false);
      expect(polkadot.verify(message, { signature, address: polkadotZero })).toBe(false);
      expect(sui.verify(message, { signature, publicKey: zero })).toBe(false);
    }
  });

  it("tries both readings of text that is base64 and base58 at once", () => {
    const { publicKey } = ed25519Vectors.solana;
    const signature =
      "1iUszJXF9bm3xyRRZtDF9fnK7prEQrXM8Aty48USkjGnf2yCPrANRkNqbJ5NbZfwndkuNvCiRVT98ZaEoSAYDA";
    expect(base58.decode(signature)).toHaveLength(64);
    for (const text of [signature, `${signature}==`]) {
      expect(ed25519.verify("650005", { signature: text, publicKey })).toBe(true);
      expect(ed25519.verify("650006", { signature: text, publicKey })).toBe(false);
    }
  });

  it("reads the signature as hex, base64 or the base58 Solana prints", () => {
    const { message, signature, address } = ed25519Vectors.solana;
    const raw = bytes(signature);
    for (const form of [`0x${signature}`, raw.toBase64(), base58.encode(raw)]) {
      expect(ed25519.verify(message, { signature: form, address, chain: "solana" })).toBe(true);
    }
    for (const form of ["", "l0", base58.encode(raw.subarray(1)), "1".repeat(10_000)]) {
      expect(ed25519.verify(message, { signature: form, address, chain: "solana" })).toBe(false);
    }
  });
});
