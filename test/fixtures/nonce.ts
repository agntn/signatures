/** The nonce reuse vector of agntn/keys#196: z1 is SHA-256 of "one", z2 of "two". */
export const reusedNonceVector = {
  privateKey: "1234567890abcdef",
  nonce: "0badc0ffee",
  r: "719d9d9b90eb4cd45ca9db4248429d1f9e8097c15bd0ec8cd5f492711d42dba1",
  first: {
    s: "a408a6a0ed88e5f7ab22fce472b2099672306596282d9fc2d3caeb1cf49c2c54",
    z: "7692c3ad3540bb803c020b3aee66cd8887123234ea0c6e7143c0add73ff431ed",
  },
  second: {
    s: "7d6c4c5f3f0c0b7757fa64f3748d40672c88f184d61b7f87e7a8959d7ddf97c8",
    z: "3fc4ccfe745870e2c0d99f71f30ff0656c8dedd41cc1d7d3d376b0dbe685e2f3",
  },
} as const;

/**
 * Two inputs of the Bitcoin transaction 9ec4bc49...c4b1 from 2012, signed under one nonce. r and s
 * are on chain, z is the sighash `extractSignatures` of @agntn/keys 0.9.3 works out for each input.
 */
export const reusedNonce2012 = {
  publicKey:
    "04dbd0c61532279cf72981c3584fc32216e0127699635c2789f549e0730c059b81ae133016a69c21e23f1859a95f06d52b7bf149a8f2fe4e8535c8a829b449c5ff",
  first: {
    type: "ecdsa",
    r: "d47ce4c025c35ec440bc81d99834a624875161a26bf56ef7fdc0f5d52f843ad1",
    s: "44e1ff2dfd8102cf7a47c21d5c9fd5701610d04953c6836596b4fe9dd2f53e3e",
    z: "c0e2d0a89a348de88fda08211c70d1d7e52ccef2eb9459911bf977d587784c6e",
    hashType: 1,
    publicKey:
      "04dbd0c61532279cf72981c3584fc32216e0127699635c2789f549e0730c059b81ae133016a69c21e23f1859a95f06d52b7bf149a8f2fe4e8535c8a829b449c5ff",
  },
  second: {
    type: "ecdsa",
    r: "d47ce4c025c35ec440bc81d99834a624875161a26bf56ef7fdc0f5d52f843ad1",
    s: "9a5f1c75e461d7ceb1cf3cab9013eb2dc85b6d0da8c3c6e27e3a5a5b3faa5bab",
    z: "17b0f41c8c337ac1e18c98759e83a8cccbc368dd9d89e5f03cb633c265fd0ddc",
    hashType: 1,
    publicKey:
      "04dbd0c61532279cf72981c3584fc32216e0127699635c2789f549e0730c059b81ae133016a69c21e23f1859a95f06d52b7bf149a8f2fe4e8535c8a829b449c5ff",
  },
} as const;

/**
 * RFC 6979 vectors of btcd's TestRFC6979 (btcec/ecdsa/signature_test.go at 8c40eb7): key, nonce
 * and low-s signature. z is SHA-256 of "sample" and of "Satoshi Nakamoto", whose s btcd flipped.
 */
export const knownNonceVectors = {
  asSigned: {
    privateKey: "cca9fbcc1b41e5a95d369eaa6ddcff73b61a4efaa279cfc6567e8daa39cbaf50",
    publicKey: "0391f1ed66d63e12df118095ae010152f6cf65ffee656831f3000c28c4421d8e5b",
    nonce: "2df40ca70e639d89528a6b670d9d48d9165fdc0febc0974056bdce192b8e16a3",
    r: "af340daf02cc15c8d5d08d7735dfe6b98a474ed373bdb5fbecf7571be52b3842",
    s: "5009fb27f37034a9b24b707b7c6b79ca23ddef9e25f7282e8a797efe53a8f124",
    z: "af2bdbe1aa9b6ec1e2ade1d694f41fc71a831d0268e9891562113d8a62add1bf",
  },
  flipped: {
    privateKey: "0000000000000000000000000000000000000000000000000000000000000001",
    publicKey: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    nonce: "8f8a276c19f4149656b280621e358cce24f5f52542772691ee69063b74f15d15",
    r: "934b1ea10a4b3c1757e2b0c017d0b6143ce3c9a7e6a4a49860d7a6ab210ee3d8",
    s: "2442ce9d2b916064108014783e923ec36b49743e2ffa1c4496f01a512aafd9e5",
    z: "a0dc65ffca799873cbea0ac274015b9526505daaaed385155425f7337704883e",
  },
} as const;
