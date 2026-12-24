import { subtractScalars } from "@agntn/curves/secp256k1";
import { describe, expect, it } from "vite-plus/test";
import * as eip191 from "../src/eip191.ts";
import * as eip712 from "../src/eip712.ts";
import { ecrecover } from "../src/secp256k1.ts";
import * as tip191 from "../src/tip191.ts";
import { evmRecoverTestVectors } from "./fixtures/eip712.ts";
import { KEY, KEY_ONE, compactVectors, ethereumVectors, tronVectors } from "./fixtures/messages.ts";

const privateKey = Uint8Array.fromHex(KEY);
const { address, publicKey } = ethereumVectors;

describe("eip191", () => {
  it.each(ethereumVectors.messages)(
    "hashes and signs %j as ethers does",
    (message, digest, signed) => {
      expect(eip191.hash(message).toHex()).toBe(digest);
      expect(eip191.sign(message, { privateKey })).toBe(signed);
      expect(eip191.recover(message, { signature: signed })).toEqual({ publicKey, address });
      expect(eip191.verify(message, { signature: signed, address })).toBe(true);
      expect(eip191.verify(message, { signature: signed, publicKey })).toBe(true);
      expect(eip191.verify(`${message} `, { signature: signed, address })).toBe(false);
    },
  );

  it("recovers the viem signature of agntn/keys#195", () => {
    const { message, signature, address: signer } = evmRecoverTestVectors.personalSign;
    expect(eip191.recover(message, { signature }).address).toBe(signer);
  });

  it("takes the signature with or without 0x and v as 0 or 1", () => {
    const [[message, , signature]] = ethereumVectors.messages;
    const bare = signature.slice(2);
    const zeroBased = `${bare.slice(0, 128)}0${Number.parseInt(bare.slice(128), 16) - 27}`;
    for (const form of [bare, bare.toUpperCase(), zeroBased]) {
      expect(eip191.verify(message, { signature: form, address })).toBe(true);
      expect(eip191.recover(message, { signature: form }).address).toBe(address);
    }
  });

  it("fails a wrong v, a high s and a foreign signer instead of passing r||s alone", () => {
    const [[message, , signature]] = ethereumVectors.messages;
    const digits = signature.slice(2);
    const flippedV = `${digits.slice(0, 128)}${digits.endsWith("1b") ? "1c" : "1b"}`;
    const highS = digits.slice(0, 64) + subtractScalars(0n, digits.slice(64, 128));
    const malleated = `${highS}${digits.endsWith("1b") ? "1c" : "1b"}`;
    for (const form of [flippedV, malleated]) {
      expect(eip191.verify(message, { signature: form, publicKey })).toBe(false);
      expect(eip191.verify(message, { signature: form, address })).toBe(false);
    }
    /** ecrecover knows no low s rule, so recovery still names the signer of the malleated one. */
    expect(eip191.recover(message, { signature: malleated }).address).toBe(address);
    const other = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266";
    expect(eip191.verify(message, { signature, address: other })).toBe(false);
  });

  it("reads the compact form of EIP-2098, whose top bit of s is the parity", () => {
    const { address: signer, even, odd } = compactVectors;
    for (const [message, signature] of [even, odd]) {
      expect(eip191.verify(message, { signature, address: signer })).toBe(true);
      expect(eip191.verify(`${message}!`, { signature, address: signer })).toBe(false);
      expect(eip191.verify(message, { signature, address })).toBe(false);
    }
    const [message, signature] = odd;
    expect(eip191.recover(message, { signature }).address).toBe(signer);
    expect(() => eip191.recover(even[0], { signature: even[1] })).toThrow("carries no v");
  });

  it("refuses half of a surrogate pair instead of signing U+FFFD", () => {
    for (const text of ["\uD800", "a\uDFFFb"]) {
      expect(() => eip191.sign(text, { privateKey: Uint8Array.fromHex(KEY) })).toThrow(
        "half of a surrogate pair",
      );
      const [[, , signature]] = ethereumVectors.messages;
      expect(() => eip191.verify(text, { signature, address })).toThrow(TypeError);
    }
  });

  it("checks r||s without v against either signer, but recovers nobody from it", () => {
    const [[message, , signature]] = ethereumVectors.messages;
    const compact = signature.slice(0, 130);
    expect(eip191.verify(message, { signature: compact, publicKey })).toBe(true);
    expect(eip191.verify(message, { signature: compact, address })).toBe(true);
    expect(() => eip191.recover(message, { signature: compact })).toThrow("carries no v");
  });

  it("holds a mixed case address to EIP-55 and takes a plain one", () => {
    const [[message, , signature]] = ethereumVectors.messages;
    for (const form of [address.toLowerCase(), `0x${address.slice(2).toUpperCase()}`]) {
      expect(eip191.verify(message, { signature, address: form })).toBe(true);
    }
    const broken = address.replace("CD2a", "Cd2a");
    expect(() => eip191.verify(message, { signature, address: broken })).toThrow("EIP-55");
    expect(() => eip191.verify(message, { signature, address: "vitalik.eth" })).toThrow(RangeError);
  });

  it("answers false for unreadable signatures and says why in recover", () => {
    for (const signature of ["", "0x", "0xzz", "00".repeat(66)]) {
      expect(eip191.verify("m", { signature, address })).toBe(false);
      expect(() => eip191.recover("m", { signature })).toThrow("65 bytes of r||s||v");
    }
    const badV = `${"11".repeat(64)}25`;
    expect(() => eip191.recover("m", { signature: badV })).toThrow("v must be 27, 28, 0 or 1");
    const noKey = `${"ff".repeat(64)}1b`;
    expect(() => eip191.recover("m", { signature: noKey })).toThrow("recovers no public key");
  });
});

describe("tip191", () => {
  it.each(tronVectors.messages)(
    "hashes and signs %j as TronWeb does",
    (message, digest, signed) => {
      const key = Uint8Array.fromHex(KEY_ONE);
      expect(tip191.hash(message).toHex()).toBe(digest);
      expect(tip191.sign(message, { privateKey: key })).toBe(signed);
      expect(tip191.recover(message, { signature: signed }).address).toBe(tronVectors.address);
      expect(tip191.verify(message, { signature: signed, address: tronVectors.address })).toBe(
        true,
      );
      expect(eip191.verify(message, { signature: signed, publicKey })).toBe(false);
    },
  );

  it("refuses an address with a broken checksum or from another chain", () => {
    const [[message, , signature]] = tronVectors.messages;
    for (const form of [address, "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HD", "T"]) {
      expect(() => tip191.verify(message, { signature, address: form })).toThrow(RangeError);
    }
  });
});

describe("eip712", () => {
  it.each(["mail", "hunt"] as const)("signs and verifies the %s vector", (name) => {
    const { typedData, digest, signature, address: signer } = evmRecoverTestVectors[name];
    const signed = eip712.sign(typedData, { privateKey: Uint8Array.fromHex(KEY) });
    expect(eip712.hash(typedData).toHex()).toBe(digest);
    if (name === "hunt") expect(signed).toBe(`0x${signature}`);
    expect(eip712.recover(typedData, { signature }).address).toBe(signer);
    expect(eip712.verify(typedData, { signature, address: signer })).toBe(true);
    const changed = { ...typedData, domain: { ...typedData.domain, name: "Other" } };
    expect(eip712.verify(changed, { signature, address: signer })).toBe(false);
  });

  it("answers in TRON's address form and takes it back", () => {
    const { typedData, signature, address: signer } = evmRecoverTestVectors.mail;
    const tron = eip712.recover(typedData, { signature, chain: "tron" }).address;
    expect(tron).toMatch(/^T[1-9A-HJ-NP-Za-km-z]{33}$/u);
    expect(eip712.verify(typedData, { signature, address: tron })).toBe(true);
    expect(eip712.verify(typedData, { signature, address: signer })).toBe(true);
    expect(eip712.verify(typedData, { signature, address: tronVectors.address })).toBe(false);
  });
});

describe("ecrecover", () => {
  it("recovers the signer of a bare digest and wants all 32 bytes of it", () => {
    const { digest, signature, address: signer } = evmRecoverTestVectors.mail;
    expect(ecrecover(Uint8Array.fromHex(digest), { signature }).address).toBe(signer);
    expect(() => ecrecover(new Uint8Array(31), { signature })).toThrow("Digest must be 32 bytes");
  });
});
