import { getPublicKey, verify as verifySchnorr } from "@agntn/curves/bip340";
import {
  addScalars,
  convertPoint,
  multiplyGenerator,
  multiplyScalars,
  secp256k1 as curve,
  subtractScalars,
} from "@agntn/curves/secp256k1";
import { sha256 } from "@agntn/hashes/sha2";
import { describe, expect, it } from "vite-plus/test";
import { taggedHash } from "../src/core/tagged-hash.ts";
import { recoverKnownNonce, recoverReusedNonce } from "../src/secp256k1.ts";
import { knownNonceVectors, reusedNonce2012, reusedNonceVector } from "./fixtures/nonce.ts";

const { r, first, second } = reusedNonceVector;

/* A scalar as the 64 hex digits the recovery writes. */
const padded = (value: string): string => value.padStart(64, "0");

/* A scalar taken from n, the other half s may sit in. */
const negated = (scalar: string): string => subtractScalars(0n, scalar);

/* The scalar whose point has an even y, the one BIP340 signs with. */
const evenY = (scalar: string): string =>
  multiplyGenerator(scalar).startsWith("02") ? scalar : negated(scalar);

/* Two BIP340 signatures of one key over two messages with one nonce, built by hand. */
const schnorrPair = (
  messages: readonly Uint8Array[] = ["one", "two"].map((label) =>
    sha256(new TextEncoder().encode(label)),
  ),
): {
  publicKey: string;
  privateKey: string;
  signatures: { r: string; s: string; z: string }[];
} => {
  const privateKey = evenY(padded("c0ffee1234"));
  const nonce = evenY(padded("badcafe"));
  const publicKey = getPublicKey(privateKey);
  const rx = multiplyGenerator(nonce).slice(2);
  const signatures = messages.map((message) => {
    const signed = Uint8Array.fromHex(rx + publicKey + message.toHex());
    const challenge = BigInt(`0x${taggedHash("BIP0340/challenge", signed).toHex()}`) % curve.n;
    const s = addScalars(nonce, multiplyScalars(challenge, privateKey));
    expect(verifySchnorr(rx + s, { message: message.toHex(), publicKey })).toBe(true);
    return { r: rx, s, z: message.toHex() };
  });
  return { publicKey, privateKey, signatures };
};

describe("recoverReusedNonce", () => {
  it("solves the ECDSA vector of agntn/keys#196 for d and k", () => {
    expect(
      recoverReusedNonce([
        { r, ...first },
        { r, ...second },
      ]),
    ).toEqual({
      privateKey: padded(reusedNonceVector.privateKey),
      nonce: padded(reusedNonceVector.nonce),
      publicKey: multiplyGenerator(padded(reusedNonceVector.privateKey)),
    });
  });

  it("takes s negated to the other half and still finds the key", () => {
    const recovered = recoverReusedNonce([
      { r, ...first },
      { r, s: negated(second.s), z: second.z },
    ]);
    expect(recovered.privateKey).toBe(padded(reusedNonceVector.privateKey));
  });

  it("recovers the key behind two inputs of a 2012 transaction", () => {
    const { publicKey, first: one, second: two } = reusedNonce2012;
    const recovered = recoverReusedNonce([one, two]);
    expect(multiplyGenerator(recovered.privateKey, { compressed: false })).toBe(publicKey);
    expect(recovered.publicKey).toBe(convertPoint(publicKey));
  });

  it("solves BIP340 with the x-only key and returns the even y scalar", () => {
    const { publicKey, privateKey, signatures } = schnorrPair();
    const [a, b] = signatures;
    if (a === undefined || b === undefined) throw new Error("missing signature");
    const pair = [
      { ...a, type: "schnorr" },
      { ...b, type: "schnorr" },
    ] as const;
    const recovered = recoverReusedNonce(pair, { publicKey });
    expect(recovered).toMatchObject({ privateKey, publicKey });
    expect(() => recoverReusedNonce(pair)).toThrow(/x-only public key/u);
  });

  it("tells apart Schnorr messages that differ by the curve order", () => {
    const low = Uint8Array.fromHex(padded("1"));
    const high = Uint8Array.fromHex(padded((1n + curve.n).toString(16)));
    const { publicKey, privateKey, signatures } = schnorrPair([low, high]);
    const [a, b] = signatures;
    if (a === undefined || b === undefined) throw new Error("missing signature");
    const recovered = recoverReusedNonce(
      [
        { ...a, type: "schnorr" },
        { ...b, type: "schnorr" },
      ],
      { publicKey },
    );
    expect(recovered.privateKey).toBe(privateKey);
  });

  it("reads Schnorr r as an x coordinate below the field prime, not a scalar", () => {
    const { publicKey, signatures } = schnorrPair();
    const [a, b] = signatures;
    if (a === undefined || b === undefined) throw new Error("missing signature");
    const recoverWith = (x: bigint): unknown =>
      recoverReusedNonce(
        [
          { ...a, r: x.toString(16), type: "schnorr" },
          { ...b, r: x.toString(16), type: "schnorr" },
        ],
        { publicKey },
      );
    expect(() => recoverWith(curve.n)).toThrow(/does not match publicKey/u);
    expect(() => recoverWith(curve.p)).toThrow(/field prime/u);
  });

  it("refuses pairs that leak nothing or disagree", () => {
    const one = { r, ...first };
    const two = { r, ...second };
    expect(() => recoverReusedNonce([one, { ...two, r: "01" }])).toThrow(/different r/u);
    expect(() => recoverReusedNonce([one, { ...two, z: first.z }])).toThrow(/same digest/u);
    const wrapped = (1n + curve.n).toString(16);
    expect(() =>
      recoverReusedNonce([
        { ...one, z: "1" },
        { ...two, z: wrapped },
      ]),
    ).toThrow(/same digest/u);
    expect(() => recoverReusedNonce([one, { ...two, type: "schnorr" }])).toThrow(TypeError);
    expect(() => recoverReusedNonce([one, { ...two, s: "0" }])).toThrow(/from 1/u);
    expect(() => recoverReusedNonce([one, { ...two, s: "0x1" }])).toThrow(TypeError);
    const other = multiplyGenerator(2n);
    expect(() => recoverReusedNonce([one, two], { publicKey: other })).toThrow(/does not match/u);
    expect(() =>
      recoverReusedNonce([{ ...one, publicKey: other }, two], { publicKey: one.r }),
    ).toThrow(TypeError);
    expect(() => recoverReusedNonce([one, { ...two, s: first.s }])).toThrow(/No key verifies/u);
  });
});

describe("recoverKnownNonce", () => {
  const { asSigned, flipped } = knownNonceVectors;

  /* r, s and z of a vector, the part a signature carries. */
  const signed = (
    vector: Readonly<{ r: string; s: string; z: string }>,
  ): { r: string; s: string; z: string } => ({ r: vector.r, s: vector.s, z: vector.z });

  it("recovers btcd's key from its RFC 6979 nonce, s as given first", () => {
    const keys = recoverKnownNonce(signed(asSigned), { nonce: asSigned.nonce });
    expect(keys).toHaveLength(2);
    expect(keys[0]).toEqual({
      privateKey: asSigned.privateKey,
      nonce: asSigned.nonce,
      publicKey: asSigned.publicKey,
      flipped: false,
    });
    expect(keys[1]?.flipped).toBe(true);
    expect(keys[1]?.publicKey).not.toBe(asSigned.publicKey);
  });

  it("finds key 1 behind the signature btcd lowered, as the flipped reading", () => {
    const keys = recoverKnownNonce(signed(flipped), { nonce: flipped.nonce });
    expect(keys.map((key) => key.flipped)).toEqual([false, true]);
    expect(keys[1]).toEqual({
      privateKey: flipped.privateKey,
      nonce: negated(flipped.nonce),
      publicKey: flipped.publicKey,
      flipped: true,
    });
    const high = { ...signed(flipped), s: negated(flipped.s) };
    const [original] = recoverKnownNonce(high, { nonce: flipped.nonce });
    expect(original).toMatchObject({ privateKey: flipped.privateKey, flipped: false });
  });

  it("lets a public key on the signature settle the reading", () => {
    const { first: one, second: two } = reusedNonce2012;
    const { privateKey, nonce } = recoverReusedNonce([one, two]);
    const keys = recoverKnownNonce(one, { nonce });
    expect(keys.map((key) => key.privateKey)).toEqual([privateKey]);
  });

  it("lets publicKey settle the reading, compressed or not", () => {
    const uncompressed = convertPoint(flipped.publicKey, { compressed: false });
    for (const publicKey of [flipped.publicKey, uncompressed]) {
      const keys = recoverKnownNonce(signed(flipped), { nonce: flipped.nonce, publicKey });
      expect(keys).toHaveLength(1);
      expect(keys[0]?.privateKey).toBe(flipped.privateKey);
    }
    expect(() =>
      recoverKnownNonce(signed(flipped), { nonce: flipped.nonce, publicKey: asSigned.publicKey }),
    ).toThrow(new RangeError("Neither key the nonce gives matches publicKey"));
  });

  it("refuses a nonce that does not give r, reversed bytes included", () => {
    const reversed = Uint8Array.fromHex(asSigned.nonce).reverse().toHex();
    for (const nonce of [reversed, flipped.nonce, "02"]) {
      expect(() => recoverKnownNonce(signed(asSigned), { nonce })).toThrow(
        new RangeError("The nonce does not give r, so it is not the nonce of this signature"),
      );
    }
  });

  it("takes the expected key with one 0x in front, never two", () => {
    const { asSigned } = knownNonceVectors;
    const { r, s, z, nonce, publicKey, privateKey } = asSigned;
    const recovered = (key: string) => recoverKnownNonce({ r, s, z }, { nonce, publicKey: key });
    expect(recovered(`0x${publicKey}`).map((key) => key.privateKey)).toEqual([privateKey]);
    expect(() => recovered(`0x0x${publicKey}`)).toThrow("publicKey must be a SEC1 public key");
  });

  it("refuses scalars out of range and malformed hex", () => {
    const order = curve.n.toString(16);
    for (const nonce of ["0", order]) {
      expect(() => recoverKnownNonce(signed(asSigned), { nonce })).toThrow(/from 1 to the curve/u);
    }
    for (const part of ["r", "s"] as const) {
      expect(() =>
        recoverKnownNonce({ ...signed(asSigned), [part]: order }, { nonce: asSigned.nonce }),
      ).toThrow(/from 1 to the curve/u);
    }
    for (const nonce of [`0x${asSigned.nonce}`, `${asSigned.nonce}00`, "", "zz"]) {
      expect(() => recoverKnownNonce(signed(asSigned), { nonce })).toThrow(
        new TypeError("nonce must be hex without 0x, up to 64 digits"),
      );
    }
    expect(() =>
      recoverKnownNonce({ ...signed(asSigned), type: "schnorr" }, { nonce: asSigned.nonce }),
    ).toThrow(new TypeError("recoverKnownNonce solves ECDSA only"));
  });

  it("refuses a call without the options object", () => {
    const usage = "recoverKnownNonce(signature, { nonce, publicKey })";
    expect(() => {
      Reflect.apply(recoverKnownNonce, undefined, [signed(asSigned)]);
    }).toThrow(new TypeError(`Pass one signature and the nonce in the options: ${usage}`));
    expect(() => {
      Reflect.apply(recoverKnownNonce, undefined, [[signed(asSigned)], { nonce: asSigned.nonce }]);
    }).toThrow(new TypeError(`Pass one signature and the nonce in the options: ${usage}`));
    expect(() => {
      Reflect.apply(recoverKnownNonce, undefined, [signed(asSigned), asSigned.nonce]);
    }).toThrow(new TypeError(`Pass the options as an object: ${usage}`));
    expect(() => {
      Reflect.apply(recoverKnownNonce, undefined, [signed(asSigned), { nonce: 5 }]);
    }).toThrow(TypeError);
  });
});
