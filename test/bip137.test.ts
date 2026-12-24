import { subtractScalars } from "@agntn/curves/secp256k1";
import { describe, expect, it } from "vite-plus/test";
import { hash, recover, sign, verify } from "../src/bip137.ts";
import {
  KEY,
  KEY_ONE,
  bip137Vectors,
  coreHashes,
  coreVectors,
  keyAddresses,
} from "./fixtures/messages.ts";

const bytes = (hex: string): Uint8Array => Uint8Array.fromHex(hex);

/* A signature from hex as signmessage prints it. */
const printed = (hex: string): string => bytes(hex).toBase64();

/* A signature with another header byte. */
const withHeader = (signature: string, header: number): string => {
  const changed = Uint8Array.fromBase64(signature);
  changed[0] = header;
  return changed.toBase64();
};

describe("bip137 against other tools", () => {
  it.each(coreHashes)("hashes %s messages as its node does", (chain, message, digest) => {
    expect(hash(message, { chain }).toHex()).toBe(digest);
  });

  it.each(coreVectors)("accepts $source", ({ chain, message, signature, address, publicKey }) => {
    const signer = recover(message, { signature, chain });
    if (publicKey !== undefined) {
      expect(signer.publicKey).toBe(publicKey);
      expect(verify(message, { signature, publicKey, chain })).toBe(true);
    }
    expect(verify(message, { signature, address: address ?? signer.address, chain })).toBe(true);
    expect(verify(`${message}.`, { signature, address: address ?? signer.address, chain })).toBe(
      false,
    );
  });

  it.each(coreVectors.filter((vector) => vector.privateKey !== undefined))(
    "signs the same bytes as $source",
    ({ chain, message, signature, privateKey = "", compressed }) => {
      const signed = sign(message, { privateKey: bytes(privateKey), chain, compressed });
      expect(signed).toBe(signature);
    },
  );

  it.each(bip137Vectors.signatures)(
    "reads the BIP137 header for %s, and Electrum's for every type",
    (...vector) => {
      const [type, address, bip137, electrum] = vector;
      const { message } = bip137Vectors;
      expect(recover(message, { signature: printed(bip137) })).toMatchObject({
        address,
        addressType: type,
      });
      for (const signature of [printed(bip137), printed(electrum)]) {
        expect(verify(message, { signature, address })).toBe(true);
      }
    },
  );

  it("keeps a SegWit header to its own address type", () => {
    const [, [, , p2sh], [, , segwit]] = bip137Vectors.signatures;
    const { message } = bip137Vectors;
    const { publicKey } = recover(message, { signature: printed(segwit) });
    const legacyHeader = withHeader(printed(segwit), 32);
    const { address } = recover(message, { signature: legacyHeader });
    expect(verify(message, { signature: legacyHeader, address })).toBe(true);
    expect(verify(message, { signature: printed(segwit), address })).toBe(false);
    expect(verify(message, { signature: printed(segwit), publicKey })).toBe(true);
    expect(
      verify(message, { signature: printed(p2sh), address: bip137Vectors.signatures[2][1] }),
    ).toBe(false);
  });
});

describe("bip137 addresses", () => {
  const privateKey = bytes(KEY);

  it.each(["legacy", "p2sh", "segwit"] as const)("signs for the %s address of a key", (type) => {
    const signature = sign("mine", { privateKey, addressType: type });
    expect(recover("mine", { signature })).toMatchObject({
      address: keyAddresses.bitcoin[type],
      addressType: type,
    });
    for (const other of ["legacy", "p2sh", "segwit"] as const) {
      const holds = type === "legacy" || other === type;
      expect(verify("mine", { signature, address: keyAddresses.bitcoin[other] })).toBe(holds);
    }
  });

  it("signs for an address type a header stands for, and nothing else", () => {
    for (const addressType of ["last", "uncompressed", "taproot", "toString"]) {
      expect(() => {
        Reflect.apply(sign, undefined, ["mine", { privateKey, addressType }]);
      }).toThrow(`bitcoin signs messages for no "${addressType}" address`);
    }
    for (const addressType of ["p2sh", "segwit"] as const) {
      expect(() => sign("mine", { privateKey, addressType, compressed: false })).toThrow(
        "Only legacy hashes an uncompressed key",
      );
    }
  });

  it("refuses an address with a character that only lowercases to ASCII", () => {
    const signature = sign("mine", { privateKey: bytes(KEY_ONE) });
    const address = "BC1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KV8F3T4";
    expect(verify("mine", { signature, address })).toBe(true);
    const kelvin = address.replace("K", "\u212A");
    expect(() => verify("mine", { signature, address: kelvin })).toThrow(RangeError);
    const chain = "bitcoincash";
    const cash = keyAddresses.bitcoincash.plain.toUpperCase();
    const signed = sign("cash", { privateKey, chain });
    expect(verify("cash", { signature: signed, chain, address: cash })).toBe(true);
    const altered = cash.replace(/K(?=[^:]*$)/u, "\u212A");
    expect(altered).not.toBe(cash);
    expect(() => verify("cash", { signature: signed, chain, address: altered })).toThrow(
      RangeError,
    );
  });

  it.each(["mainnet", "testnet"] as const)("writes and reads Litecoin %s addresses", (network) => {
    const addresses = keyAddresses.litecoinKeyOne[network];
    for (const addressType of ["legacy", "p2sh", "segwit"] as const) {
      const options = { privateKey: bytes(KEY_ONE), chain: "litecoin", addressType } as const;
      const signature = sign("silver", options);
      const signer = recover("silver", { signature, chain: "litecoin", network });
      expect(signer.address).toBe(addresses[addressType]);
      const { address } = signer;
      expect(verify("silver", { signature, chain: "litecoin", address })).toBe(true);
    }
  });

  it("takes the P2SH prefix Litecoin shared with Bitcoin before it had its own", () => {
    const signature = sign("old prefix", { privateKey, chain: "litecoin", addressType: "p2sh" });
    const address = keyAddresses.bitcoin.p2sh;
    expect(verify("old prefix", { signature, chain: "litecoin", address })).toBe(true);
  });

  it("reads CashAddr with or without its prefix, in either case, token aware or not", () => {
    const chain = "bitcoincash";
    const signature = sign("cash", { privateKey, chain });
    const { address } = recover("cash", { signature, chain });
    expect(address).toMatch(/^bitcoincash:q/u);
    const [, payload = ""] = address.split(":");
    for (const form of [address, payload, address.toUpperCase()]) {
      expect(verify("cash", { signature, chain, address: form })).toBe(true);
    }
    expect(address).toBe(keyAddresses.bitcoincash.plain);
    const { tokenAware } = keyAddresses.bitcoincash;
    expect(verify("cash", { signature, chain, address: tokenAware })).toBe(true);
    expect(() => verify("cash", { signature, chain: "ecash", address: tokenAware })).toThrow(
      RangeError,
    );
  });

  it("matches an uncompressed key to its own P2PKH address and to no SegWit one", () => {
    const signature = sign("old", { privateKey, compressed: false });
    const { address, publicKey } = recover("old", { signature });
    expect(publicKey).toHaveLength(130);
    expect(verify("old", { signature, address })).toBe(true);
    for (const other of Object.values(keyAddresses.bitcoin).slice(0, 3)) {
      expect(verify("old", { signature, address: other })).toBe(false);
    }
  });

  it("points Taproot at BIP322 and refuses text that is no address of the chain", () => {
    const signature = sign("mine", { privateKey });
    expect(() => verify("mine", { signature, address: keyAddresses.bitcoin.taproot })).toThrow(
      "A taproot address signs messages by BIP322",
    );
    for (const address of ["", "1PbwjuQP3y9F3ZnbbWUvue4zpgkQuSbgD6", "x".repeat(5000)]) {
      expect(() => verify("mine", { signature, address })).toThrow(RangeError);
    }
    expect(() =>
      verify("mine", { signature, address: keyAddresses.bitcoin.legacy, chain: "dogecoin" }),
    ).toThrow("This is no dogecoin address a message signature can speak for");
  });
});

describe("bip137 signatures that don't fit", () => {
  const privateKey = bytes(KEY);
  const { publicKey, address } = recover("m", { signature: sign("m", { privateKey }) });

  it("answers false for text that is no signature, and throws only out of recover", () => {
    /** Two characters short, a copy still decodes to 64 bytes, which are no bare r||s. */
    const whole = sign("m", { privateKey });
    for (const signature of ["", "zz", "AAAA", whole.slice(0, -2), whole.slice(0, -4)]) {
      expect(verify("m", { signature, publicKey })).toBe(false);
      expect(verify("m", { signature, address })).toBe(false);
      expect(() => recover("m", { signature })).toThrow(
        "Message signature must be 65 bytes of base64",
      );
    }
  });

  it("refuses to call a BIP322 signature invalid", () => {
    const signature = "smpAUB6B2Rbupzua8LTQIF06516wzl+cwKy1be8RgoiW0riyXdKwe6GTz";
    expect(() => verify("m", { signature, address })).toThrow("This is a BIP322 signature");
  });

  it("holds SegWit headers to chains with SegWit", () => {
    const signature = sign("m", { privateKey, chain: "dogecoin" });
    for (const header of [26, 35, 39, 43]) {
      const changed = withHeader(signature, header);
      expect(() => recover("m", { signature: changed, chain: "dogecoin" })).toThrow(
        "Message signature header must be 27 to 34 on dogecoin",
      );
    }
    expect(() => sign("m", { privateKey, chain: "dogecoin", addressType: "segwit" })).toThrow(
      RangeError,
    );
  });

  it("takes bare r||s next to a key or an address, low s only", () => {
    const compact = Uint8Array.fromBase64(sign("m", { privateKey })).subarray(1).toHex();
    expect(verify("m", { signature: compact, publicKey })).toBe(true);
    expect(verify("m", { signature: `0x${compact}`, address })).toBe(true);
    const high = compact.slice(0, 64) + subtractScalars(0n, compact.slice(64));
    expect(verify("m", { signature: high, publicKey })).toBe(false);
  });

  it("reads the wrapped s Core reads under its header", () => {
    const signature = Uint8Array.fromBase64(sign("m", { privateKey }));
    const high = bytes(subtractScalars(0n, signature.subarray(33).toHex()));
    const flipped = Uint8Array.from(signature);
    flipped.set(high, 33);
    flipped[0] = (signature[0] ?? 0) ^ 1 ? 63 - (signature[0] ?? 0) : 0;
    expect(verify("m", { signature: flipped.toBase64(), address })).toBe(true);
  });
});

describe("bip137 call shapes", () => {
  const privateKey = bytes(KEY);
  const signature = sign("m", { privateKey });

  it("takes the key as bytes and says so to a caller with hex", () => {
    expect(() => {
      Reflect.apply(sign, undefined, ["m", { privateKey: KEY }]);
    }).toThrow("privateKey takes raw bytes");
    expect(() => {
      Reflect.apply(sign, undefined, ["m", privateKey]);
    }).toThrow("Pass the private key as bytes in the options");
    for (const key of [new Uint8Array(32), new Uint8Array(31), new Uint8Array(32).fill(255)]) {
      expect(() => sign("m", { privateKey: key })).toThrow(RangeError);
    }
  });

  it("wants exactly one signer and a message", () => {
    const { publicKey, address } = recover("m", { signature });
    for (const options of [{ signature }, { signature, publicKey, address }]) {
      expect(() => {
        Reflect.apply(verify, undefined, ["m", options]);
      }).toThrow("Name the signer by publicKey or by address");
    }
    expect(() => {
      Reflect.apply(verify, undefined, [undefined, { signature, address }]);
    }).toThrow("A message is a string or bytes");
    expect(() => verify("m", { signature, publicKey: "02ff" })).toThrow(
      "Invalid SEC1 secp256k1 public key",
    );
  });

  it("signs bytes and the text they spell alike, on a known chain only", () => {
    const text = "żółw";
    const options = { privateKey, chain: "bitcoinsv" } as const;
    expect(sign(new TextEncoder().encode(text), options)).toBe(sign(text, options));
    expect(() => {
      Reflect.apply(hash, undefined, ["m", { chain: "toString" }]);
    }).toThrow('No signmessage preamble for "toString"');
  });
});
