import { describe, expect, it } from "vite-plus/test";
import { inspect, verify } from "../src/openpgp.ts";
import {
  bindingData,
  certificationData,
  directData,
  edKey,
  join,
  keyBlock,
  packet,
  rsaKey,
  signatureBody,
  signedMessage,
  subpacket,
  uint,
  userId,
  type BuiltKey,
  type SignatureShape,
} from "./fixtures/openpgp-builder.ts";

/* Keys start at T, messages get signed 100 seconds later. */
const T = 1_700_000_000;
const primary = edKey(1, T);
const message = signedMessage("pay 10", primary, [T + 100]);

const flags = (value: number): Uint8Array => subpacket(27, [value]);
const expires = (after: number): Uint8Array => subpacket(9, uint(after, 4));
const marked = subpacket(25, [1]);
const [CERTIFY, BOTH] = [0x01, 0x03];

/* A signature by the primary key over itself alone. */
const direct = (
  type: number,
  shape: Pick<SignatureShape, "created" | "hashed" | "hashId">,
): Uint8Array => packet(2, signatureBody(primary, { type, data: directData(primary), ...shape }));

/* A signing subkey, bound and signed back over the hashes given. */
const signingSubkey = (subkey: BuiltKey, backHash: 2 | 8): Uint8Array => {
  const data = bindingData(primary, subkey);
  const back = signatureBody(subkey, { type: 0x19, created: T, data, hashId: backHash });
  const hashed = [flags(0x02), subpacket(32, back)];
  const binding = signatureBody(primary, { type: 0x18, created: T, data, hashed });
  return join(packet(14, subkey.body), packet(2, binding));
};

const check = (rest: readonly Uint8Array[]) =>
  verify(message, { publicKey: keyBlock(primary, rest) });

describe("OpenPGP key properties", () => {
  const signing = { created: T, hashed: [flags(BOTH)] };

  it("verifies the plain key every case below bends", () => {
    expect(check([userId(primary, "alice", signing)])).toMatchObject({
      state: "valid",
      warnings: [],
    });
  });

  it("reads an empty key flags subpacket as no flag set, as RFC 9580 section 5.2.3.29 says", () => {
    const empty = userId(primary, "alice", { created: T, hashed: [subpacket(27, [])] });
    expect(check([empty])).toMatchObject({
      state: "invalid",
      reason: "The key isn't marked for signing",
    });
  });

  it("lets the direct key signature speak before any user ID", () => {
    const certifyOnly = direct(0x1f, { created: T, hashed: [flags(CERTIFY)] });
    expect(check([certifyOnly, userId(primary, "alice", { created: T })]).state).toBe("invalid");
    expect(check([certifyOnly, userId(primary, "alice", signing)]).state).toBe("invalid");
    const short = direct(0x1f, { created: T, hashed: [expires(50)] });
    expect(check([short, userId(primary, "alice", signing)])).toMatchObject({
      state: "valid",
      warnings: [expect.stringContaining("The key had expired when this was signed")],
    });
  });

  it("looks past an expiry of 0, as GnuPG does", () => {
    const never = direct(0x1f, { created: T, hashed: [expires(0)] });
    const alice = userId(primary, "alice", { created: T, hashed: [flags(BOTH), expires(50)] });
    expect(check([never, alice]).warnings).toHaveLength(1);
    expect(check([never, userId(primary, "alice", signing)]).warnings).toEqual([]);
  });

  it.each([
    ["both marked primary", [marked], [marked]],
    ["none marked primary", [], []],
    ["the older one marked primary", [marked], []],
  ])("believes the newest user ID, %s", (_, older, newer) => {
    const alice = userId(primary, "alice", { created: T, hashed: [flags(BOTH), ...older] });
    const retired = { created: T + 10, hashed: [flags(CERTIFY), ...newer] };
    const expiring = { created: T + 10, hashed: [flags(BOTH), expires(50), ...newer] };
    const [bob, short] = [retired, expiring].map((shape) => userId(primary, "bob", shape));
    if (bob === undefined || short === undefined) throw new Error("No second user ID");
    for (const rest of [
      [alice, bob],
      [bob, alice],
    ]) {
      expect(check(rest).state).toBe("invalid");
    }
    for (const rest of [
      [alice, short],
      [short, alice],
    ]) {
      expect(check(rest).warnings).toHaveLength(1);
    }
  });

  it("reads flags off a User Attribute only when no user ID holds", () => {
    const image = Uint8Array.of(2, 1, 0);
    const data = certificationData(primary, image, 0xd1);
    const attribute = join(
      packet(17, image),
      packet(2, signatureBody(primary, { type: 0x13, data, ...signing, created: T + 10 })),
    );
    const certifyOnly = userId(primary, "alice", { created: T, hashed: [flags(CERTIFY)] });
    expect(check([certifyOnly, attribute]).state).toBe("invalid");
    expect(check([attribute]).state).toBe("valid");
  });

  it("takes a key revocation wherever it sits", () => {
    const reason = subpacket(29, [2]);
    const revocation = direct(0x20, { created: T + 50, hashed: [reason] });
    const alice = userId(primary, "alice", signing);
    for (const rest of [
      [revocation, alice],
      [alice, revocation],
    ]) {
      expect(check(rest).warnings).toEqual([
        "The key was revoked on 2023-11-14T22:14:10.000Z (compromised)",
      ]);
      expect(inspect(keyBlock(primary, rest))).toMatchObject({
        primary: { revoked: { reason: "compromised" } },
      });
    }
  });
});

describe("OpenPGP subkeys", () => {
  const alice = userId(primary, "alice", { created: T, hashed: [flags(BOTH)] });
  const subkey = rsaKey(T);
  const signed = signedMessage("pay 10", subkey, [T + 100]);
  const checkSubkey = (rest: readonly Uint8Array[]) =>
    verify(signed, { publicKey: keyBlock(primary, [alice, ...rest]) });

  it("calls a subkey that signs back over SHA-1 inconclusive, as every other link", () => {
    expect(checkSubkey([signingSubkey(subkey, 8)]).state).toBe("valid");
    expect(checkSubkey([signingSubkey(subkey, 2)])).toMatchObject({
      state: "inconclusive",
      reason:
        "The math checks out, but the subkey's back signature uses SHA1, which RFC 9580 tells verifiers not to accept",
    });
  });

  it("skips a subkey of a version it can't read, and counts it", () => {
    const next = packet(14, join(5, uint(T, 4), 18, uint(0, 4)));
    const stray = packet(2, signatureBody(primary, { type: 0x18, created: T, data: next }));
    expect(check([alice, next, stray]).state).toBe("valid");
    const block = keyBlock(primary, [alice, next, stray, signingSubkey(subkey, 8)]);
    expect(inspect(block)).toMatchObject({ unreadSubkeys: 1, subkeys: [{ bound: true }] });
    expect(verify(signed, { publicKey: block }).state).toBe("valid");
  });

  it("calls a stranger's signature invalid, whatever other version went unread", () => {
    const v5 = packet(14, join(5, uint(T, 4), 18, uint(0, 4)));
    const point = new Uint8Array(32).fill(7);
    const v6 = packet(14, join(6, uint(T, 4), 27, uint(32, 4), point));
    for (const unread of [v5, v6]) {
      expect(check([alice, unread]).state).toBe("valid");
      const { state, reason } = checkSubkey([unread]);
      expect(state).toBe("invalid");
      expect(reason).toContain("which this key block doesn't hold");
    }
  });

  it("says why it can't tell when a subkey of the signature's version went unread", () => {
    const [n, e] = [new Uint8Array(1025).fill(0xff), [1, 0, 1]];
    const huge = join(4, uint(T, 4), 1, uint(1025 * 8, 2), n, uint(17, 2), e);
    expect(check([alice, packet(14, huge)]).state).toBe("valid");
    expect(() => checkSubkey([packet(14, huge)])).toThrow(
      new RangeError("OpenPGP key numbers longer than 8192 bits aren't read"),
    );
  });
});

describe("OpenPGP self-signature checks", () => {
  it("lets no damaged copy speak for the signature it was copied from", () => {
    const data = certificationData(primary, new TextEncoder().encode("alice"));
    const body = signatureBody(primary, { type: 0x13, created: T, data, hashed: [flags(BOTH)] });
    /** The left 16 bits of the digest sit right behind the empty unhashed area. */
    const at = 6 + ((body[4] ?? 0) << 8) + (body[5] ?? 0) + 2;
    const damaged = body.with(at, (body[at] ?? 0) ^ 1);
    const id = packet(13, new TextEncoder().encode("alice"));
    expect(check([id, packet(2, damaged)]).state).toBe("invalid");
    expect(check([id, packet(2, damaged), packet(2, body)]).state).toBe("valid");
    expect(check([id, packet(2, body), packet(2, damaged)]).state).toBe("valid");
  });

  it("spends no time on copies and bare user IDs, however many times it is asked", () => {
    const many = signedMessage(
      "pay 10",
      primary,
      Array.from({ length: 16 }, (_, index) => T + 100 + index),
    );
    const name = "a".repeat(60_000);
    const forged = packet(2, join(4, 0x13, 22, 8, uint(6, 2), 5, 2, uint(T, 4), uint(0, 2), 0, 0));
    const id = packet(13, new TextEncoder().encode(name));
    const copies = [id, ...Array.from({ length: 4000 }, () => forged)];
    const bare = Array.from({ length: 20_000 }, () => packet(13, []));
    const started = performance.now();
    for (const rest of [copies, bare]) {
      expect(verify(many, { publicKey: keyBlock(primary, rest) })).toMatchObject({
        state: "invalid",
        reason: "The key has no valid self-signature, so nothing ties it together",
      });
    }
    expect(performance.now() - started).toBeLessThan(2000);
  });
});

describe("OpenPGP text", () => {
  const publicKey = keyBlock(primary, [
    userId(primary, "alice", { created: T, hashed: [flags(BOTH)] }),
  ]);

  it("refuses half of a surrogate pair, which would read as the U+FFFD somebody signed", () => {
    const replaced = signedMessage("pay \uFFFD", primary, [T + 100]);
    expect(verify(replaced, { publicKey }).state).toBe("valid");
    const broken = replaced.replace("\uFFFD", "\uD800");
    expect(() => verify(broken, { publicKey })).toThrow("half of a surrogate pair");
    expect(() => inspect(broken)).toThrow(TypeError);
  });

  it("wants an empty line before the text, not one of other whitespace", () => {
    const head = "-----BEGIN PGP SIGNED MESSAGE-----\n";
    expect(verify(message.replace(`${head}\n`, `${head} \t\n`), { publicKey }).state).toBe("valid");
    expect(() => verify(message.replace(`${head}\n`, `${head}\u3000\n`), { publicKey })).toThrow(
      TypeError,
    );
  });

  it("keeps the input out of its errors", () => {
    const label = "-----BEGIN PGP SIGNATURE IS VALID, IDENTITY MATCH-----";
    expect(() => verify(label, { publicKey })).toThrow(
      new TypeError("Expected a -----BEGIN PGP SIGNED MESSAGE----- block"),
    );
    const secret = publicKey.replace("\n\n", "\n\n-----SECRETSECRET\n");
    const refusal = (() => {
      try {
        inspect(secret);
      } catch (error) {
        return error;
      }
      return undefined;
    })();
    expect(refusal).toBeInstanceOf(TypeError);
    expect(String(refusal)).not.toContain("SECRETSECRET");
    expect(String(refusal)).toContain("must be base64 lines");
  });
});
