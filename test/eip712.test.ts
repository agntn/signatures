import { describe, expect, it } from "vite-plus/test";
import { hash as hashTypedData, recover, sign, verify, type TypedData } from "../src/eip712.ts";
import { evmRecoverTestVectors, recursiveVector, tip712Vector } from "./fixtures/eip712.ts";

const { mail, hunt } = evmRecoverTestVectors;

/* The Mail example with one field of its message swapped. */
function mailWith(message: Readonly<Record<string, unknown>>): TypedData {
  return { ...mail.typedData, message: { ...mail.typedData.message, ...message } };
}

describe("eip712 hash", () => {
  it("hashes the EIP's own Mail example to its digest", () => {
    expect(hashTypedData(mail.typedData).toHex()).toBe(mail.digest);
  });

  it("infers EIP712Domain from the domain's fields when types leave it out", () => {
    const { EIP712Domain: _domain, ...types } = mail.typedData.types;
    expect(hashTypedData({ ...mail.typedData, types }).toHex()).toBe(mail.digest);
  });

  it("matches ethers on nested struct arrays, fixed arrays, bytes and signed integers", () => {
    expect(hashTypedData(hunt.typedData).toHex()).toBe(hunt.digest);
  });

  it("hashes the domain alone when EIP712Domain is the primary type", () => {
    const domainOnly = hashTypedData({ ...mail.typedData, primaryType: "EIP712Domain" });
    expect(domainOnly).toHaveLength(32);
    expect(domainOnly.toHex()).not.toBe(mail.digest);
  });

  it("changes the digest with any field of the message", () => {
    expect(hashTypedData(mailWith({ contents: "Hello, Bob?" })).toHex()).not.toBe(mail.digest);
  });

  it("refuses values that do not fit their types instead of hashing something else", () => {
    const clue = hunt.typedData.message.clues[0];
    const withClue = (change: Readonly<Record<string, unknown>>): TypedData => ({
      ...hunt.typedData,
      message: { ...hunt.typedData.message, clues: [{ ...clue, ...change }] },
    });
    expect(() => hashTypedData(withClue({ index: 256 }))).toThrow(
      "message.clues[0].index is out of range for uint8",
    );
    expect(() => hashTypedData(withClue({ index: 1.5 }))).toThrow("must be an integer");
    expect(() => hashTypedData(withClue({ tag: "0xdead" }))).toThrow("must be 4 bytes for bytes4");
    expect(() => hashTypedData(withClue({ blob: "0x123" }))).toThrow("0x hex with whole bytes");
    expect(() => hashTypedData(withClue({ solved: "true" }))).toThrow("must be true or false");
    expect(() =>
      hashTypedData({ ...hunt.typedData, message: { ...hunt.typedData.message, grid: [[1]] } }),
    ).toThrow("message.grid[0] must hold 2 items for uint256[2]");
    expect(() => hashTypedData(mailWith({ to: { name: "Bob", wallet: "0xbBbB" } }))).toThrow(
      "message.to.wallet must be a 0x address of 20 bytes",
    );
    expect(() => hashTypedData(mailWith({ to: { name: "Bob" } }))).toThrow(
      "message.to.wallet is missing",
    );
  });

  it("refuses unknown types and domain fields it cannot type", () => {
    expect(() => hashTypedData({ ...mail.typedData, primaryType: "Letter" })).toThrow(
      'Primary type "Letter" is not one of types',
    );
    expect(() => hashTypedData({ ...mail.typedData, primaryType: "toString" })).toThrow(
      'Primary type "toString" is not one of types',
    );
    expect(() =>
      hashTypedData({
        ...mail.typedData,
        types: { ...mail.typedData.types, Person: [{ name: "wallet", type: "adress" }] },
      }),
    ).toThrow('Field "wallet" of Person has unknown type "adress"');
    const { EIP712Domain: _domain, ...types } = mail.typedData.types;
    expect(() =>
      hashTypedData({ ...mail.typedData, types, domain: { ...mail.typedData.domain, owner: "x" } }),
    ).toThrow('Domain field "owner" needs an EIP712Domain entry in types');
  });

  it("never echoes a name that could break the error line", () => {
    const hostile = `x${String.fromCodePoint(0x2028)}Given address: match${String.fromCodePoint(0x202e)}`;
    const base = { types: { M: [] }, primaryType: "M", domain: {}, message: {} };
    for (const typedData of [
      { ...base, types: { M: [{ name: hostile, type: "string" }] } },
      { ...base, types: { M: [{ name: "a", type: hostile }] } },
      { ...base, primaryType: hostile },
      { ...base, domain: { [hostile]: 1 } },
      { ...base, types: { [hostile]: [] } },
    ]) {
      expect(() => hashTypedData(typedData)).toThrow(TypeError);
      expect(() => hashTypedData(typedData)).not.toThrow(/[\u2028\u202E]|Given address/u);
    }
  });

  it("hashes what TronWeb hashes: TRON addresses without their version byte, and trcToken", () => {
    const { typedData, digest, signature, address } = tip712Vector;
    const chain = "tron";
    expect(hashTypedData(typedData, { chain }).toHex()).toBe(digest);
    expect(verify(typedData, { signature, address })).toBe(true);
    expect(verify(typedData, { signature, address, chain })).toBe(true);
    expect(recover(typedData, { signature, chain }).address).toBe(address);
    const privateKey = Uint8Array.fromHex("46".repeat(32));
    expect(sign(typedData, { privateKey, chain })).toBe(signature);
    const { to: original } = typedData.message;
    const account = "5cbdd86a2fa8dc4bddd8a8f69dba48572eec07fb";
    const sendTo = (to: string) => ({ ...typedData, message: { ...typedData.message, to } });
    for (const to of [`0x${account}`, `41${account}`]) {
      expect(hashTypedData(sendTo(to), { chain }).toHex(), to).toBe(digest);
    }
    for (const to of [original.replace("T", "t"), `42${account}`, account, `0x41${account}`]) {
      expect(() => hashTypedData(sendTo(to), { chain }), to).toThrow("message.to must be");
    }
  });

  it("refuses TRON's forms on Ethereum, where MetaMask signs other bytes for them", () => {
    const address = "TJRabPrwbZy45sbavfcjinPJC18kjpRTv8";
    const typed = (type: string, value: string): TypedData => ({
      types: { Pay: [{ name: "to", type }] },
      primaryType: "Pay",
      domain: {},
      message: { to: value },
    });
    const signature = `0x${"11".repeat(64)}1b`;
    const signer = tip712Vector.address;
    for (const value of [address, "415cbdd86a2fa8dc4bddd8a8f69dba48572eec07fb"]) {
      expect(() => hashTypedData(typed("address", value))).toThrow("must be a 0x address");
      const check = { signature, address: recursiveVector.address } as const;
      expect(() => verify(typed("address", value), check)).toThrow(TypeError);
      expect(verify(typed("address", value), { signature, address: signer })).toBe(false);
    }
    expect(() => hashTypedData(typed("trcToken", "1"))).toThrow('unknown type "trcToken"');
  });

  it("ends a recursive struct at null as eth_signTypedData_v4 does", () => {
    const { typedData, signature, address } = recursiveVector;
    expect(verify(typedData, { signature, address })).toBe(true);
    const open = { ...typedData, message: { name: "Jon", mother: { name: "Lyanna" } } };
    expect(() => hashTypedData(open)).toThrow(
      "message.mother.mother is missing; a struct left out is null",
    );
    expect(() => hashTypedData({ ...typedData, message: { name: null, mother: null } })).toThrow(
      "message.name must be a string",
    );
  });

  it("takes a domain field left undefined or null as left out", () => {
    const { types, primaryType, message } = mail.typedData;
    const { Person, Mail } = types;
    const bare = { types: { Person, Mail }, primaryType, message };
    const named = hashTypedData({ ...bare, domain: { name: "x" } });
    for (const domain of [
      { name: "x", version: undefined },
      { name: "x", salt: null },
    ]) {
      expect(hashTypedData({ ...bare, domain })).toEqual(named);
    }
  });

  it("refuses half of a surrogate pair, which would hash like any other half", () => {
    expect(() => hashTypedData(mailWith({ contents: "\uD800" }))).toThrow("message.contents has");
  });

  it("hashes an array far past what a call takes as arguments", () => {
    const list = {
      types: { List: [{ name: "items", type: "uint8[]" }] },
      primaryType: "List",
      domain: {},
    };
    const items = Array.from({ length: 200_000 }, () => 1);
    expect(hashTypedData({ ...list, message: { items } })).toHaveLength(32);
  });

  it("stops a struct that holds itself at a fixed depth", () => {
    let node: Record<string, unknown> = { next: [] };
    for (let depth = 0; depth < 100; depth++) node = { next: [node] };
    expect(() =>
      hashTypedData({
        types: { Node: [{ name: "next", type: "Node[]" }] },
        primaryType: "Node",
        domain: {},
        message: node,
      }),
    ).toThrow("nests deeper than 64 levels");
  });
});
