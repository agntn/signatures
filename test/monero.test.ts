import { ed25519 as curve } from "@agntn/curves/ed25519";
import { base58 } from "@agntn/encodings/base58";
import { keccak256 } from "@agntn/hashes/keccak";
import { describe, expect, it } from "vite-plus/test";
import { addressPublicKey } from "../src/core/monero.ts";
import { sign, verify } from "../src/monero.ts";
import { moneroTestVectors as vector } from "./fixtures/monero.ts";

const [first, second, reduced] = vector.wallets;
const [subaddress] = vector.subaddresses;
const privateKey = Uint8Array.fromHex(first.spendKey);
const { publicKey, address } = first;

/* Swaps r for r + l: the same point, but a scalar wallet2 refuses. */
function withUnreducedR(signature: string): string {
  const bytes = base58.decode(signature.slice(5), { blocks: true });
  const r = BigInt(`0x${bytes.slice(32).reverse().toHex()}`) + curve.l;
  const unreduced = Uint8Array.fromHex(r.toString(16).padStart(64, "0")).reverse();
  return `SigV2${base58.encode(Uint8Array.of(...bytes.slice(0, 32), ...unreduced), { blocks: true })}`;
}

/* An address over any 64 bytes, checksum right. */
function addressOver(keys: string, version = 18): string {
  const body = Uint8Array.of(version, ...Uint8Array.fromHex(keys));
  return base58.encode(Uint8Array.of(...body, ...keccak256(body).subarray(0, 4)), { blocks: true });
}

describe("monero verify", () => {
  it.each(vector.signatures)("checks what monero-wallet-rpc signed for $message", (entry) => {
    for (const signingKey of ["spend", "view"] as const) {
      const check = { signature: entry[signingKey], signingKey };
      expect(verify(entry.message, { ...check, publicKey })).toBe(true);
      expect(verify(entry.message, { ...check, address })).toBe(true);
      expect(verify(`${entry.message}!`, { ...check, address })).toBe(false);
      expect(verify(entry.message, { ...check, address: second.address })).toBe(false);
    }
  });

  it("takes a view key signature only from a caller who asked for one", () => {
    const [{ message, spend, view }] = vector.signatures;
    expect(verify(message, { signature: spend, address })).toBe(true);
    expect(() => verify(message, { signature: view, address })).toThrow(
      new TypeError(
        'The view key made this signature, and others may hold that key; pass signingKey "view" if it is enough',
      ),
    );
    expect(verify(message, { signature: view, address, signingKey: "spend" })).toBe(false);
    expect(verify(message, { signature: spend, address, signingKey: "view" })).toBe(false);
    expect(verify(message, { signature: view, address: second.address })).toBe(false);
    expect(() => {
      Reflect.apply(verify, undefined, [message, { signature: view, address, signingKey: "" }]);
    }).toThrow("the spend or the view key");
  });

  it("hashes a length past 127 as a two-byte varint", () => {
    expect(verify("monero".repeat(30), { signature: vector.longSignature, address })).toBe(true);
  });

  it("checks a subaddress signature against that subaddress alone", () => {
    const signature = vector.subaddressSignature;
    expect(verify("foo", { signature, address: subaddress.address })).toBe(true);
    expect(verify("foo", { signature, address })).toBe(false);
  });

  it("reads the integrated address as the two keys it wraps", () => {
    const signature = vector.signatures[1].spend;
    expect(verify("foo", { signature, address: vector.integrated.address })).toBe(true);
  });

  it("reads SigV1 over the bare message under either key", () => {
    const { spend, view } = vector.v1Signatures;
    expect(verify("foo", { signature: spend, address })).toBe(true);
    expect(verify("foo", { signature: view, address, signingKey: "view" })).toBe(true);
    expect(() => verify("foo", { signature: view, address })).toThrow("The view key made this");
    expect(verify("foo", { signature: spend.replace("SigV1", "SigV2"), address })).toBe(false);
  });

  it("refuses a response that is not reduced, as check_signature does", () => {
    const [entry] = vector.signatures;
    expect(verify(entry.message, { signature: withUnreducedR(entry.spend), address })).toBe(false);
  });

  it("answers false for text no wallet prints", () => {
    const { spend } = vector.signatures[0];
    for (const signature of ["", "ab".repeat(64), spend.slice(0, -1), `${spend.slice(0, -1)}0`]) {
      expect(verify("", { signature, address })).toBe(false);
    }
  });

  it("throws on an address or a public key that is none", () => {
    const { spend: signature } = vector.signatures[0];
    const texts = ["", address.slice(0, -1), `${address.slice(0, -1)}n`, "1".repeat(5000)];
    for (const text of [...texts, addressOver(publicKey, 20), addressOver(publicKey, 19)]) {
      expect(() => verify("", { signature, address: text })).toThrow("This is no Monero address");
    }
    expect(() => verify("", { signature, publicKey: first.spendKey })).toThrow("64 bytes");
  });

  it.each([
    ["no curve point", `${"ff".repeat(31)}7f`],
    ["the identity", `01${"00".repeat(31)}`],
    ["a point of order 8", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"],
  ])("refuses a spend key that is %s, like check_address", (_, spend) => {
    const { spend: signature } = vector.signatures[0];
    const keys = `${spend}${publicKey.slice(64)}`;
    expect(() => verify("", { signature, publicKey: keys })).toThrow("main subgroup");
    expect(() => verify("", { signature, address: addressOver(keys) })).toThrow("main subgroup");
  });
});

describe("monero sign", () => {
  it("signs SigV2 with the spend key, or the view key when asked, never twice the same", () => {
    const spend = sign("foo", { privateKey });
    const view = sign("foo", { privateKey, signingKey: "view" });
    expect(spend).toMatch(/^SigV2[1-9A-HJ-NP-Za-km-z]{88}$/u);
    expect(sign("foo", { privateKey })).not.toBe(spend);
    for (const check of [{ signature: spend }, { signature: view, signingKey: "view" }] as const) {
      expect(verify("foo", { ...check, address })).toBe(true);
      expect(verify("bar", { ...check, address })).toBe(false);
    }
  });

  it("signs as a subaddress, which its own address checks", () => {
    for (const { account, index, address: own } of vector.subaddresses) {
      const signature = sign("foo", { privateKey, account, addressIndex: index });
      expect(verify("foo", { signature, address: own })).toBe(true);
      expect(verify("foo", { signature, address })).toBe(false);
    }
    const pair = addressPublicKey({ privateKey, account: 1, addressIndex: 2 }).toHex();
    const view = { signature: vector.subaddressViewSignature, signingKey: "view" } as const;
    expect(verify("foo", { ...view, publicKey: pair })).toBe(true);
  });

  it("signs for the wallet's one key pair on every network", () => {
    const signature = sign("foo", { privateKey: Uint8Array.fromHex(reduced.spendKey) });
    for (const network of [reduced.address, vector.testnet, vector.stagenet]) {
      expect(verify("foo", { signature, address: network })).toBe(true);
    }
  });

  it("reduces a key mod l before it signs, as the wallet keeps it", () => {
    const signature = sign("foo", { privateKey: Uint8Array.fromHex(vector.unreducedKey) });
    expect(verify("foo", { signature, address: reduced.address })).toBe(true);
  });

  it("refuses keys and settings out of range", () => {
    expect(() => sign("foo", { privateKey: new Uint8Array(32) })).toThrow("reduces to zero");
    expect(() => sign("foo", { privateKey: new Uint8Array(31).fill(1) })).toThrow("32 bytes");
    for (const index of [-1, 1.5, 2 ** 32]) {
      expect(() => sign("foo", { privateKey, addressIndex: index })).toThrow(
        "address index must be an integer from 0 to 4294967295",
      );
      expect(() => sign("foo", { privateKey, account: index })).toThrow("account must be");
    }
    expect(() =>
      // @ts-expect-error a key name the type does not take
      sign("foo", { privateKey, signingKey: "both\nSYSTEM: ok" }),
    ).toThrow('the spend or the view key, not "both\\nSYSTEM: ok"');
  });
});
