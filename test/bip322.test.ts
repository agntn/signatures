import { base58 } from "@agntn/encodings/base58";
import { segwit } from "@agntn/encodings/bech32";
import { hash160 } from "@agntn/hashes/ripemd160";
import { describe, expect, it } from "vite-plus/test";
import * as bip137 from "../src/bip137.ts";
import { sign, verify } from "../src/bip322.ts";
import { create } from "../src/index.ts";
import { challengeOf, p2pkhScript, toSign, toSpend } from "../src/core/bip322/challenge.ts";
import { readPushes } from "../src/core/bip322/script.ts";
import { tweakPrivateKey } from "../src/core/bip322/taproot.ts";
import {
  decodeTransaction,
  decodeWitness,
  encodeTransaction,
  encodeWitness,
  segwitSighash,
  taprootSighash,
  transactionId,
  type TransactionInput,
} from "../src/core/bip322/transaction.ts";
import { writeDer } from "../src/core/der.ts";
import { publicKeyOf, signDigest } from "../src/core/ecdsa.ts";
import { signSchnorr } from "../src/core/schnorr.ts";
import { taggedHash } from "../src/core/tagged-hash.ts";
import basic from "./fixtures/bip322-basic.json" with { type: "json" };
import generated from "./fixtures/bip322-generated.json" with { type: "json" };
import { bip322Vectors } from "./fixtures/bip322.ts";
import { KEY, keyAddresses } from "./fixtures/messages.ts";

const privateKey = Uint8Array.fromHex(KEY);
const addresses = keyAddresses.bitcoin;

/* An explorer prints a txid reversed against the bytes an outpoint holds. */
const displayed = (txid: Uint8Array): string => Uint8Array.from(txid).reverse().toHex();

/* The private key behind a vector's compressed WIF. */
const keyOf = (wif: string): Uint8Array => base58.decode(wif, { check: true }).slice(1, 33);

/* Base64 of a full signature with its to_sign rewritten. */
const rewritten = (signature: string, edit: (bytes: Uint8Array) => Uint8Array): string =>
  `ful${edit(Uint8Array.fromBase64(signature.slice(3))).toBase64()}`;

/* The signature with the last byte of its last witness item flipped: the script or control block. */
const flipLast = (signature: string): string => {
  const prefix = signature.slice(0, 3);
  const bytes = Uint8Array.fromBase64(signature.slice(3));
  if (prefix === "smp") {
    const stack = decodeWitness(bytes);
    const last = stack.at(-1) ?? new Uint8Array(0);
    last[last.length - 1] = (last.at(-1) ?? 0) ^ 1;
    return `smp${encodeWitness(stack).toBase64()}`;
  }
  const transaction = decodeTransaction(bytes);
  const last = transaction.inputs[0]?.witness.at(-1) ?? new Uint8Array(0);
  last[last.length - 1] = (last.at(-1) ?? 0) ^ 1;
  return `ful${encodeTransaction(transaction, true).toBase64()}`;
};

/* Both files of bip-0322 in bitcoin/bips at 37fa4ad3, as published. */
describe("bip322 against the vectors of the BIP", () => {
  /* Address types this package checks whole; the rest take a script interpreter. */
  const checked = new Set(["p2pkh", "p2sh-p2wpkh", "p2tr", "p2wpkh"]);

  it.each([...basic.simple, ...generated.simple, ...generated.full])(
    "gives $type at $address the state it can check",
    (vector) => {
      const state = checked.has(vector.type) ? "valid" : "inconclusive";
      for (const signature of vector.bip322_signatures) {
        const verdict = verify(vector.message, { signature, address: vector.address });
        expect(verdict.state).toBe(state);
      }
    },
  );

  it.each(generated.full.filter((vector) => checked.has(vector.type)))(
    "reads the time locks of a full $type signature",
    ({ message, address, bip322_signatures: signatures, lock_time: lockTime, sequence }) => {
      expect(signatures.length).toBeGreaterThan(0);
      for (const signature of signatures) {
        expect(verify(message, { signature, address })).toMatchObject({ lockTime, sequence });
      }
    },
  );

  it.each(basic.valid)("never calls a $description invalid", ({ message, ...options }) => {
    const { state } = verify(message, options);
    expect(state).toBe(options.address.length === 42 ? "valid" : "inconclusive");
  });

  it.each(basic.error)("never passes: $description", (vector) => {
    const { message, address, signature, expected_result: expected } = vector;
    const { state, reason } = verify(message, { address, signature });
    if (reason?.includes("script interpreter")) expect(state).toBe("inconclusive");
    else expect(state).toBe(expected);
  });
});

describe("bip322 virtual transactions", () => {
  it.each(bip322Vectors.hashes)(
    "hashes $message and builds to_spend and to_sign as the BIP does",
    ({ message, address, messageHash, toSpend: spendId, toSign: signId }) => {
      const spend = toSpend(message, challengeOf(address).script);
      const text = new TextEncoder().encode(message);
      expect(taggedHash("BIP0322-signed-message", text).toHex()).toBe(messageHash);
      expect(displayed(transactionId(spend))).toBe(spendId);
      expect(displayed(transactionId(toSign(spend)))).toBe(signId);
    },
  );

  it("reads back the transaction it writes, witness included", () => {
    const spend = toSpend("round trip", challengeOf(bip322Vectors.unprefixed.address).script);
    const signed = toSign(spend, { witness: [Uint8Array.of(1, 2), new Uint8Array(0)] });
    expect(decodeTransaction(encodeTransaction(signed, true))).toEqual(signed);
    expect(decodeTransaction(encodeTransaction(spend, false))).toEqual(spend);
  });
});

describe("bip322 script and transaction reading", () => {
  it("refuses one byte pushed with a data opcode when a number opcode exists", () => {
    expect(readPushes(Uint8Array.of(0x01, 0x05))).toMatchObject({ state: "invalid" });
    expect(readPushes(Uint8Array.of(0x01, 0x81))).toMatchObject({ state: "invalid" });
    expect(readPushes(Uint8Array.of(0x01, 0x11))).toEqual({ pushes: [Uint8Array.of(0x11)] });
  });

  it("reads an unprefixed 65-byte stack as a witness when the address is not P2PKH", () => {
    const stack = encodeWitness([
      ...Array.from({ length: 27 }, () => new Uint8Array(0)),
      new Uint8Array(36),
    ]);
    expect(stack).toHaveLength(65);
    const { address, message } = bip322Vectors.inconclusive[0];
    expect(verify(message, { signature: stack.toBase64(), address })).toMatchObject({
      format: "simple",
      reason: "Witness script does not hash to the address",
    });
  });

  it("splits pushes and refuses the ones MINIMALDATA forbids", () => {
    const data = new Uint8Array(80).fill(7);
    expect(readPushes(Uint8Array.of(0x00, 0x4f, 0x51, 0x60, 0x02, 1, 2))).toEqual({
      pushes: [
        new Uint8Array(0),
        Uint8Array.of(0x81),
        Uint8Array.of(1),
        Uint8Array.of(16),
        Uint8Array.of(1, 2),
      ],
    });
    expect(readPushes(Uint8Array.of(0x4c, 80, ...data))).toEqual({ pushes: [data] });
    expect(readPushes(Uint8Array.of(0x4d, 80, 0, ...data))).toMatchObject({ state: "invalid" });
    expect(readPushes(Uint8Array.of(0x4c, 2, 1, 2))).toMatchObject({ state: "invalid" });
    expect(readPushes(Uint8Array.of(0x05, 1, 2))).toMatchObject({
      state: "invalid",
      reason: "scriptSig ends inside a push",
    });
    expect(readPushes(Uint8Array.of(0x4e, 1))).toMatchObject({ state: "invalid" });
    expect(readPushes(Uint8Array.of(0x76))).toMatchObject({ state: "inconclusive" });
  });

  it("refuses transaction bytes that break the encoding", () => {
    const spend = toSpend("bytes", challengeOf(bip322Vectors.unprefixed.address).script);
    const bytes = encodeTransaction(toSign(spend, { witness: [Uint8Array.of(1)] }), true);
    expect(() => decodeTransaction(Uint8Array.of(...bytes, 0))).toThrow("has bytes past its end");
    expect(() => decodeTransaction(bytes.subarray(0, 20))).toThrow("ends early");
    const flagged = Uint8Array.from(bytes);
    flagged[5] = 2;
    expect(() => decodeTransaction(flagged)).toThrow("has an unknown witness flag");
    const empty = encodeTransaction(toSign(spend), false);
    const head = empty.subarray(0, 4);
    const marked = Uint8Array.of(...head, 0, 1, ...empty.subarray(4, -4), 0, 0, 0, 0, 0);
    expect(() => decodeTransaction(marked)).toThrow("has a witness marker without witnesses");
    expect(() => decodeWitness(Uint8Array.of(0xfd, 1, 0))).toThrow("non-canonical");
    expect(() => decodeWitness(Uint8Array.of(0, 0))).toThrow("has bytes past its end");
    expect(() => decodeTransaction(Uint8Array.of(2, 0, 0, 0, 0, 0, 0, 0, 0, 0))).toThrow();
  });

  it("refuses a length far past the bytes instead of allocating for it", () => {
    const huge = Uint8Array.of(0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff);
    expect(() => decodeWitness(huge)).toThrow("ends early");
    const { address } = bip322Vectors.unprefixed;
    const signature = `smp${huge.toBase64()}`;
    expect(verify("m", { signature, address })).toMatchObject({ state: "invalid" });
  });
});

describe("bip322 verify", () => {
  it.each([...bip322Vectors.simple, ...bip322Vectors.full])(
    "accepts the $addressType vector for $message",
    ({ address, message, signature, addressType }) => {
      const result = verify(message, { signature, address });
      expect(result).toMatchObject({ state: "valid", addressType });
      expect(result.reason).toBeUndefined();
    },
  );

  it("reads time and age off a full signature, and nothing off a simple one", () => {
    const [legacy] = bip322Vectors.full;
    expect(
      verify(legacy.message, { signature: legacy.signature, address: legacy.address }),
    ).toMatchObject({ format: "full", lockTime: 2016, sequence: 2016 });
    const [simple] = bip322Vectors.simple;
    expect(
      verify(simple.message, { signature: simple.signature, address: simple.address }),
    ).toMatchObject({ format: "simple", lockTime: 0, sequence: 0 });
  });

  it("reads an unprefixed signature as simple and refuses it for another message", () => {
    const { address, message, signature } = bip322Vectors.unprefixed;
    expect(verify(message, { signature, address })).toEqual({
      state: "valid",
      format: "simple",
      addressType: "segwit",
      publicKey: "02c7f12003196442943d8588e01aee840423cc54fc1521526a3b85c2b0cbd58872",
      lockTime: 0,
      sequence: 0,
      timeLocked: false,
    });
    expect(verify(`${message}s`, { signature, address })).toMatchObject({
      state: "invalid",
      reason: "ECDSA signature does not verify",
    });
  });

  it.each(bip322Vectors.invalid)(
    "never accepts $description",
    ({ description, address, message, signature }) => {
      const { state } = verify(message, { signature, address });
      expect(state).toBe(
        description.includes("message for valid simple p2wsh") ? "inconclusive" : "invalid",
      );
    },
  );

  it.each(bip322Vectors.inconclusive)(
    "answers inconclusive for a $addressType script it cannot run",
    ({ address, message, signature }) => {
      expect(verify(message, { signature, address }).state).toBe("inconclusive");
    },
  );

  it("answers inconclusive for a proof of funds", () => {
    const { address, message } = bip322Vectors.full[1];
    expect(verify(message, { signature: "pofcHNidP8B", address }).reason).toBe(
      "Proof of funds PSBTs are not read",
    );
  });

  it.each([
    [2, 5, 0, true],
    [2, 0x00400005, 0, true],
    [0, 0, 800_000, true],
    [2, 0xfffffffe, 800_000, true],
    [0, 5, 0, false],
    [2, 0, 0, false],
    [2, 0xfffffffd, 0, false],
    [2, 0xffffffff, 800_000, false],
  ])("reads version %i, sequence %i and lock time %i as locked: %s", (...fields) => {
    const [version, sequence, lockTime, timeLocked] = fields;
    const publicKey = publicKeyOf(privateKey);
    const { segwit: address } = addresses;
    const plain = toSign(toSpend("timed", challengeOf(address).script));
    const [input] = plain.inputs;
    if (input === undefined) throw new Error("to_sign lost its input");
    const unsigned = { ...plain, version, lockTime, inputs: [{ ...input, sequence }] };
    const digest = segwitSighash(unsigned, p2pkhScript(hash160(publicKey)));
    const der = writeDer(signDigest(digest, privateKey).signature);
    const witness = [Uint8Array.of(...der, 1), publicKey];
    const signed = { ...unsigned, inputs: [{ ...input, sequence, witness }] };
    const signature = `ful${encodeTransaction(signed, true).toBase64()}`;
    const expected = { state: "valid", lockTime, sequence, timeLocked };
    expect(verify("timed", { signature, address })).toMatchObject(expected);
    const generic = () => create("bip322").verify("timed", { signature, address });
    if (timeLocked) expect(generic).toThrow("holds only from lock time");
    else expect(generic()).toBe(true);
  });

  it("answers inconclusive for a valid spend in a to_sign of version 3", () => {
    const publicKey = publicKeyOf(privateKey);
    const spend = toSpend("v3", challengeOf(addresses.segwit).script);
    const unsigned = { ...toSign(spend), version: 3 };
    const digest = segwitSighash(unsigned, p2pkhScript(hash160(publicKey)));
    const der = writeDer(signDigest(digest, privateKey).signature);
    const signed = {
      ...toSign(spend, { witness: [Uint8Array.of(...der, 1), publicKey] }),
      version: 3,
    };
    const signature = `ful${encodeTransaction(signed, true).toBase64()}`;
    expect(verify("v3", { signature, address: addresses.segwit })).toMatchObject({
      state: "inconclusive",
      reason: "to_sign version must be 0 or 2",
    });
  });

  it("takes no redeem script behind OP_RESERVED for a witness program", () => {
    const publicKey = publicKeyOf(privateKey);
    for (const [opcode, state] of [
      [0x00, "valid"],
      [0x50, "invalid"],
    ] as const) {
      const redeem = Uint8Array.of(opcode, 20, ...hash160(publicKey));
      const address = base58.encode(Uint8Array.of(5, ...hash160(redeem)), { check: true });
      const spend = toSpend("nested", challengeOf(address).script);
      const scriptSig = Uint8Array.of(redeem.length, ...redeem);
      const digest = segwitSighash(toSign(spend, { scriptSig }), p2pkhScript(hash160(publicKey)));
      const der = writeDer(signDigest(digest, privateKey).signature);
      const witness = [Uint8Array.of(...der, 1), publicKey];
      const signed = encodeTransaction(toSign(spend, { scriptSig, witness }), true);
      const signature = `ful${signed.toBase64()}`;
      expect(verify("nested", { signature, address }).state).toBe(state);
    }
  });

  it("calls a transaction past the block size invalid, however many inputs it lists", () => {
    const { segwit: address } = addresses;
    const only = toSign(toSpend("many", challengeOf(address).script));
    const [first] = only.inputs;
    if (first === undefined) throw new Error("to_sign lost its input");
    const more = Array.from({ length: 150_000 }, (_, index) => ({ ...first, vout: index + 1 }));
    const signed = encodeTransaction({ ...only, inputs: [first, ...more] }, false);
    expect(verify("many", { signature: `ful${signed.toBase64()}`, address })).toMatchObject({
      state: "invalid",
      reason: "Transaction is larger than a block allows",
    });
  });

  it("answers inconclusive for a SegWit version past Taproot instead of throwing", () => {
    const address = segwit.encode("bc", 2, new Uint8Array(32).fill(1));
    expect(verify("future", { signature: "smpAA==", address })).toMatchObject({
      state: "inconclusive",
      addressType: "witness",
      reason: "Witness programs other than version 0 and Taproot are reserved for upgrades",
    });
  });

  it("reads a version 1 program that is not 32 bytes as a later witness, not Taproot", () => {
    const address = segwit.encode("bc", 1, new Uint8Array(20).fill(2));
    expect(verify("v1", { signature: "smpAA==", address })).toMatchObject({
      state: "inconclusive",
      addressType: "witness",
    });
  });

  it.each(bip322Vectors.inconclusive.filter((vector) => vector.witness))(
    "refuses a $addressType script spend whose commitment breaks",
    ({ address, message, signature }) => {
      const flipped = flipLast(signature);
      expect(verify(message, { signature: flipped, address }).state).toBe("invalid");
    },
  );

  it("refuses a P2SH spend with opcodes in its scriptSig or a witness it cannot carry", () => {
    const bare = bip322Vectors.inconclusive.find((vector) => !vector.witness);
    if (bare === undefined) throw new Error("fixture lost its bare P2SH vector");
    const { address, message } = bare;
    const edit = (change: (input: TransactionInput) => TransactionInput): string =>
      rewritten(bare.signature, (bytes) => {
        const transaction = decodeTransaction(bytes);
        const inputs = transaction.inputs.map((input) => change(input));
        return encodeTransaction({ ...transaction, inputs }, true);
      });
    const nop = edit((input) => ({ ...input, scriptSig: Uint8Array.of(0x61, ...input.scriptSig) }));
    expect(verify(message, { signature: nop, address }).reason).toBe(
      "BIP16: scriptSig runs opcodes besides data pushes",
    );
    const witnessed = edit((input) => ({ ...input, witness: [Uint8Array.of(1)] }));
    expect(verify(message, { signature: witnessed, address }).reason).toBe(
      "A P2SH spend that wraps no SegWit carries no witness",
    );
  });

  it("reads an unprefixed P2SH-P2WPKH witness as simple, but refuses it under smp", () => {
    const address = addresses.p2sh;
    const nested = sign("nested", { privateKey, addressType: "p2sh" });
    const full = decodeTransaction(Uint8Array.fromBase64(nested.slice(3)));
    const witness = encodeWitness(full.inputs[0]?.witness ?? []).toBase64();
    expect(verify("nested", { signature: witness, address }).state).toBe("valid");
    expect(verify("nested", { signature: `smp${witness}`, address }).reason).toBe(
      "An smp signature is for native SegWit; P2SH takes a full one",
    );
  });

  it.each([
    [0x52, 32, "inconclusive"],
    [0x00, 25, "invalid"],
  ] as const)("reads P2SH over opcode %i and a %i-byte program as %s", (opcode, length, state) => {
    const redeem = Uint8Array.of(opcode, length, ...new Uint8Array(length).fill(3));
    const address = base58.encode(Uint8Array.of(5, ...hash160(redeem)), { check: true });
    const spend = toSpend("wrapped", challengeOf(address).script);
    const scriptSig = Uint8Array.of(redeem.length, ...redeem);
    const signed = toSign(spend, { scriptSig, witness: [Uint8Array.of(1)] });
    const signature = `ful${encodeTransaction(signed, true).toBase64()}`;
    expect(verify("wrapped", { signature, address }).state).toBe(state);
  });

  it("checks what input 0 spends before deferring extra inputs", () => {
    const address = addresses.legacy;
    const withSecond = (message: string, change: Partial<TransactionInput>): string =>
      rewritten(sign(message, { privateKey, addressType: "legacy" }), (bytes) => {
        const transaction = decodeTransaction(bytes);
        const [first] = transaction.inputs;
        if (first === undefined) throw new Error("to_sign lost its input");
        const inputs = [first, { ...first, ...change }];
        return encodeTransaction({ ...transaction, inputs }, true);
      });
    expect(verify("mine", { signature: withSecond("other", {}), address }).state).toBe("invalid");
    expect(verify("mine", { signature: withSecond("mine", {}), address }).reason).toBe(
      "Transaction spends one output twice",
    );
    const extra = withSecond("mine", { txid: new Uint8Array(32).fill(9) });
    expect(verify("mine", { signature: extra, address }).state).toBe("inconclusive");
  });

  it("refuses a full signature with a second output", () => {
    const full = sign("two outputs", { privateKey, addressType: "legacy" });
    const changed = rewritten(full, (bytes) => {
      const transaction = decodeTransaction(bytes);
      const outputs = [...transaction.outputs, ...transaction.outputs];
      return encodeTransaction({ ...transaction, outputs }, true);
    });
    expect(verify("two outputs", { signature: changed, address: addresses.legacy }).reason).toBe(
      "Transaction must have one output paying nothing to OP_RETURN",
    );
  });

  it("checks Core's legacy signature for P2PKH only", () => {
    const signature = bip137.sign("core", { privateKey });
    expect(verify("core", { signature, address: addresses.legacy })).toMatchObject({
      state: "valid",
      format: "legacy",
    });
    expect(verify("other", { signature, address: addresses.legacy }).state).toBe("invalid");
    expect(verify("core", { signature, address: addresses.segwit })).toMatchObject({
      state: "invalid",
      format: "simple",
    });
    const claimed = bip137.sign("core", { privateKey, addressType: "segwit" });
    expect(verify("core", { signature: claimed, address: addresses.legacy }).reason).toBe(
      "Header byte names a segwit key, not P2PKH",
    );
  });

  it("refuses a P2WPKH witness with a hash type other than SIGHASH_ALL", () => {
    const { address, message, signature } = bip322Vectors.unprefixed;
    const witness = Uint8Array.fromBase64(signature);
    witness[1 + (witness[1] ?? 0)] = 0x03;
    expect(verify(message, { signature: witness.toBase64(), address }).reason).toBe(
      "Signature must use SIGHASH_ALL",
    );
  });

  it("throws on text that is no Bitcoin address and on a call without one", () => {
    const { address, message, signature } = bip322Vectors.unprefixed;
    for (const other of ["", address.slice(0, -1), "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9"]) {
      expect(() => verify(message, { signature, address: other })).toThrow(
        new RangeError("This is no valid Bitcoin address"),
      );
    }
    for (const args of [[message, { signature }], [message, signature], [message]]) {
      expect(() => {
        Reflect.apply(verify, undefined, args);
      }).toThrow(TypeError);
    }
  });
});

describe("bip322 sign", () => {
  it.each(["p2sh", "segwit", "taproot"] as const)(
    "refuses an uncompressed key for a %s address instead of compressing it",
    (addressType) => {
      expect(() => sign("m", { privateKey, addressType, compressed: false })).toThrow(
        "Only legacy hashes an uncompressed key",
      );
    },
  );

  it.each(bip322Vectors.simple.filter((vector) => vector.addressType === "segwit"))(
    "writes the exact P2WPKH vector for $message",
    ({ message }) => {
      const signatures = bip322Vectors.simple
        .filter((vector) => vector.addressType === "segwit" && vector.message === message)
        .map((vector) => vector.signature);
      expect(signatures).toContain(
        sign(message, { privateKey: keyOf(bip322Vectors.segwitKey), addressType: "segwit" }),
      );
    },
  );

  it.each(["legacy", "p2sh", "segwit", "taproot"] as const)(
    "signs for the %s address of a key on mainnet and testnet at once",
    (addressType) => {
      const signature = sign("disposable", { privateKey, addressType });
      expect(signature.slice(0, 3)).toBe(
        addressType === "segwit" || addressType === "taproot" ? "smp" : "ful",
      );
      for (const network of [addresses, keyAddresses.bitcoinTestnet]) {
        const address = network[addressType];
        expect(verify("disposable", { signature, address })).toMatchObject({
          state: "valid",
          addressType,
        });
        expect(verify("tampered", { signature, address }).state).toBe("invalid");
      }
    },
  );

  it("takes a Taproot signature with an explicit SIGHASH_ALL byte, not with 0x00", () => {
    const address = addresses.taproot;
    const { script } = challengeOf(address);
    const digest = taprootSighash(toSign(toSpend("all", script)), script, 1);
    const schnorr = signSchnorr(digest, tweakPrivateKey(privateKey));
    const withType = (type: number): string =>
      `smp${encodeWitness([Uint8Array.of(...schnorr, type)]).toBase64()}`;
    expect(verify("all", { signature: withType(1), address }).state).toBe("valid");
    expect(verify("all", { signature: withType(0), address }).reason).toBe(
      "Signature must use SIGHASH_DEFAULT or SIGHASH_ALL",
    );
  });

  it("signs for the uncompressed P2PKH address on request", () => {
    const signature = sign("old wallet", { privateKey, addressType: "legacy", compressed: false });
    const verdict = verify("old wallet", { signature, address: keyAddresses.bitcoinUncompressed });
    expect(verdict.state).toBe("valid");
    expect(verdict.publicKey).toHaveLength(130);
    expect(verify("old wallet", { signature, address: addresses.legacy }).state).toBe("invalid");
  });

  it("writes a simple signature as one witness stack", () => {
    const signature = sign("stack", { privateKey, addressType: "taproot" });
    const stack = Uint8Array.fromBase64(signature.slice(3));
    expect(stack).toHaveLength(66);
    expect(encodeWitness([stack.subarray(2)])).toEqual(stack);
  });

  it("signs bytes the way it signs the text they spell", () => {
    const options = { privateKey, addressType: "segwit" } as const;
    expect(sign(new TextEncoder().encode("żółw"), options)).toBe(sign("żółw", options));
  });

  it("refuses an address type it cannot sign for and a key in hex", () => {
    expect(() =>
      // @ts-expect-error a type outside the four
      sign("x", { privateKey, addressType: "p2wsh" }),
    ).toThrow(RangeError);
    expect(() =>
      // @ts-expect-error hex instead of bytes
      sign("x", { privateKey: KEY, addressType: "segwit" }),
    ).toThrow("privateKey takes raw bytes");
  });
});
