/*
 * Signatures other tools made, frozen here with the tool and its version. Every private key is a
 * public test key.
 */

/** Bytes 0 to 31 with a 1 at the end, the key half of these vectors use. */
export const KEY_ONE = "00".repeat(31) + "01";

/** The key of the ethers, Cosmos and XRPL vectors. */
export const KEY = "c85ef7d79691fe79573b1a7064c19c1a9819ebdbd1faaab1a8ec92344438aaf4";

/** One signature some node or library wrote for a chain of the Bitcoin family. */
interface CoreVector {
  readonly chain:
    | "bitcoin"
    | "bitcoingold"
    | "bitcoinsv"
    | "dash"
    | "decred"
    | "dogecoin"
    | "ecash"
    | "litecoin"
    | "zcash";
  readonly source: string;
  readonly message: string;
  readonly signature: string;
  /** Address the source gives for the signer; missing where it only gives a key. */
  readonly address?: string;
  readonly publicKey?: string;
  /** Present when the source gives the key and signs by RFC 6979 as we do. */
  readonly privateKey?: string;
  readonly compressed?: boolean;
}

export const coreVectors: readonly CoreVector[] = [
  {
    chain: "bitcoin",
    source: "Bitcoin Core rpc_signmessagewithprivkey.py",
    message: "This is just a test message",
    signature:
      "INbVnW4e6PeRmsv2Qgu8NuopvrVjkcxob+sX8OcZG0SALhWybUjzMLPdAsXI46YZGb0KQTRii+wWIQzRpG/U+S0=",
    address: "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB",
    privateKey: "d2b8a0116d641fe7d3036f8464628fb595b480414c13a301b3d4038c811c28b0",
  },
  {
    chain: "litecoin",
    source: "Litecoin Core rpc_signmessage.py at ec1b648",
    message: "This is just a test message",
    signature:
      "IGve8AOjIcu+a/nYW1PABSfmp2oQlEqLIOwPgNW5/Y5teggr8S0vy4SMdjL2Viv3iuBZjJbhvyBo0tv5m3H63b8=",
    address: "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB",
    privateKey: "d2b8a0116d641fe7d3036f8464628fb595b480414c13a301b3d4038c811c28b0",
  },
  {
    chain: "bitcoingold",
    source: "BTCGPU v0.21.3 rpc_signmessage.py",
    message: "This is just a test message",
    signature:
      "III9QOR7R8wULQSY7ymo6mN7b2QLXfc4dHbYAKS7YTU0SEbJToWkWKQegTvb87iZr8HOuHoi+hdNA49RUpoSaw4=",
    address: "mpLQjfK79b7CCV4VMJWEWAj5Mpx8Up5zxB",
    privateKey: "d2b8a0116d641fe7d3036f8464628fb595b480414c13a301b3d4038c811c28b0",
  },
  {
    chain: "bitcoinsv",
    source: "@bsv/sdk 2.0.16 BSM.test.ts",
    message: "Texas",
    signature:
      "IAV89EkfHSzAIA8cEWbbKHUYzJqcShkpWaXGJ5+mf4+YIlf3XNlr0bj9X60sNe1A7+x9qyk+zmXropMDY4370n8=",
    publicKey: "03d4d1a6c5d8c03b0e671bc1891b69afaecb40c0686188fe9019f93581b43e8334",
  },
  {
    chain: "dash",
    source: "Dash Core v23.1.8 util_tests.cpp",
    message: "Trust no one",
    signature:
      "IIOzMDkvw3GtLWXkeEYRRRH53MOLHM44sJ428Nu4NNacTPJTGcKesMJ+3s3OadYK34tpSQIhu922EviNNWTsiQg=",
    address: "XetGnWHsPXV9VSkWzB6Wn2KhZLD24gqa5j",
    privateKey: "d97f5108f11cda6eeebaaa420fef0726b1f898060b98489fa3098463c0032866",
  },
  {
    chain: "dogecoin",
    source: "bitcoinjs-message fixtures.json at 281289e",
    message: "vires is numeris",
    signature:
      "H6k+dZwJ8oOei3PCSpdj603fDvhlhQ+sqaFNIDvo/bI+Xh6zyIKGzZpyud6YhZ1a5mcrwMVtTWL+VXq/hC5Zj7s=",
    address: "DFpN6QqFfUm3gKNaxN6tNcab1FArL9cZLE",
    privateKey: KEY_ONE,
  },
  {
    chain: "dogecoin",
    source: "bitcoinjs-message fixtures.json at 281289e, uncompressed",
    message: "vires is numeris",
    signature:
      "G6k+dZwJ8oOei3PCSpdj603fDvhlhQ+sqaFNIDvo/bI+Xh6zyIKGzZpyud6YhZ1a5mcrwMVtTWL+VXq/hC5Zj7s=",
    privateKey: KEY_ONE,
    compressed: false,
  },
  {
    chain: "zcash",
    source: "Zallet verify_message.rs at f9dcd4d",
    message: "20251117: 1 Yay; 2 Yay; 3 Yay; 4 Yay; 5 Nay; 6 Nay; 7 Yay; 8 Yay; 9 Nay",
    signature:
      "H3RY+6ZfWUbzaaXxK8I42thf+f3tOrwKP2elphxAxq8tKypwJG4+V7EGR+sTWMZ5MFyvTQW8ZIV0yGU+93JTioA=",
    address: "t1VydNnkjBzfL1iAMyUbwGKJAF7PgvuCfMY",
  },
  {
    chain: "ecash",
    source: "ecash-lib messages.test.ts at b53096b, whose nonce is not RFC 6979's",
    message: "Hello, world!",
    signature:
      "IEwA92jxphriBKyCd1RI4PM0uhbVUS8qW69h/tKIMrNpGRNOqfTlBATvylddM7H5dqsjkkOc72Zc0hNdOzUiIKI=",
    publicKey: "034646ae5047316b4230d0086c8acec687f00b1cd9d1dc634f6cb358ac0a9a8fff",
  },
  {
    chain: "decred",
    source: "dcrd rpcserverhandlers_test.go at 6f6cf21",
    message: "test message",
    signature:
      "H18ier4CIfSBOk0FKPjO4mggno0ES1w2P+41GpJnnyiSRWdE2n02YwE29Sw0n2ALT3M1Q1+GQW7moKqsem1COF8=",
    address: "DsmcYVbP1Nmag2H4AS17UTvmWXmGeA7nLDx",
    privateKey: KEY_ONE,
  },
  {
    chain: "decred",
    source: "dcrd rpcserverhandlers_test.go at 6f6cf21, uncompressed",
    message: "test message",
    signature:
      "G18ier4CIfSBOk0FKPjO4mggno0ES1w2P+41GpJnnyiSRWdE2n02YwE29Sw0n2ALT3M1Q1+GQW7moKqsem1COF8=",
    address: "DsbnCMAYV13buumdjHuwiJeJWZWvgjZRTbE",
    privateKey: KEY_ONE,
    compressed: false,
  },
];

/** Message digests serialized and hashed independently of any library here. */
export const coreHashes = [
  ["bitcoin", "", "80e795d4a4caadd7047af389d9f7f220562feb6196032e2131e10563352c4bcc"],
  ["bitcoin", "hello", "cf0447ec85f0ce7150a257db32ebfcb7523dae17c36dbd1be598779fec0484f4"],
  ["bitcoin", "żółw 🐢", "b92600fa044f4cd79dcce11da333de64ebf17ceeb32c4d847226b1e9b5a23c06"],
  ["bitcoin", "a".repeat(252), "b7b164ef991d52735c6bb888642ad7eb6b6939dc984a7fceff4376be041d142f"],
  ["bitcoin", "a".repeat(253), "df167ad249ff5837e6acada677118b2ecc6757ab4cdade39caead99ef0220230"],
  [
    "bitcoin",
    "a".repeat(65_535),
    "fade4e6ebe191b9dcf869e37c4ab6a2d5f9ffc1160fbfb84370afb579af7de8d",
  ],
  [
    "bitcoin",
    "a".repeat(65_536),
    "d5db7ae9446693355e5674d5d17e7b0a29f13fc174055077d9613e9ab2b462fe",
  ],
  ["litecoin", "hello", "51bd869e89676860cf1d778b8735f5e6768da32023d3dcd951711bd21c669d4c"],
  ["litecoin", "é".repeat(127), "08bebd99b9d1fbd73231de22e544e9b0b75c0c54ab6e3128f53665cdf944477f"],
  ["ecash", "Hello, world!", "8f6b3f5a9e73fa9bcee1e28c749813665b94b4e9019d71844aee89f928af8fb3"],
  ["decred", "", "edec5d11d20ee5ea952da86dba18b453f520d778d40b1004908ed93ea22f93ce"],
  ["decred", "żółw 🐢", "6e3c8c1752e8b6fd010c84c21bfd51496ef47ff4fcc2c81142f80c208e42093b"],
  ["decred", "a".repeat(253), "f7fafe4c0f9f82d637608c35852c1a0056c9ef22d52ca43735b321d64c88cde6"],
  [
    "decred",
    "a".repeat(65_536),
    "5097489a2d963b9deec6554a0edc4528bef4fc2fe530279c486967efdab79bd7",
  ],
] as const;

/**
 * Trezor `test_signmessage.py` signatures at c33f815 in hex, under the BIP137 header, then under
 * the one Electrum gives every address: address type, address, both signatures.
 */
export const bip137Vectors = {
  message: "This is an example of a signed message.",
  signatures: [
    [
      "legacy",
      "1JAd7XCBzGudGpJQSDSfpmJhiygtLQWaGL",
      "20fd8f2f7db5238fcdd077d5204c3e6949c261d700269cefc1d9d2dcef6b95023630ee617f6c8acf9eb40c8edd704c9ca74ea4afc393f43f35b4e8958324cbdd1c",
      "20fd8f2f7db5238fcdd077d5204c3e6949c261d700269cefc1d9d2dcef6b95023630ee617f6c8acf9eb40c8edd704c9ca74ea4afc393f43f35b4e8958324cbdd1c",
    ],
    [
      "p2sh",
      "3L6TyTisPBmrDAj6RoKmDzNnj4eQi54gD2",
      "23744de4516fac5c140808015664516a32fead94de89775cec7e24dbc24fe133075ac09301c4cc8e197bea4b6481661d5b8e9bf19d8b7b8a382ecdb53c2ee0750d",
      "1f744de4516fac5c140808015664516a32fead94de89775cec7e24dbc24fe133075ac09301c4cc8e197bea4b6481661d5b8e9bf19d8b7b8a382ecdb53c2ee0750d",
    ],
    [
      "segwit",
      "bc1qannfxke2tfd4l7vhepehpvt05y83v3qsf6nfkk",
      "28b55d7600d9e9a7e2a49155ddf3cfdb8e796c207faab833010fa41fb7828889bc47cf62348a7aaa0923c0832a589fab541e8f12eb54fb711c90e2307f0f66b194",
      "20b55d7600d9e9a7e2a49155ddf3cfdb8e796c207faab833010fa41fb7828889bc47cf62348a7aaa0923c0832a589fab541e8f12eb54fb711c90e2307f0f66b194",
    ],
  ],
} as const;

/**
 * Addresses of `KEY`'s compressed public key by bip_utils 2.9.3, and of key 1 on Litecoin with
 * `@scure/base` 2.4.0. The CashAddr pair comes from `encodeCashAddr` in @agntn/keys 0.9.3, type 0
 * and the token aware type 2, an encoder the vectors of the CashTokens CHIP check there. Bitcoin's
 * testnet and uncompressed ones are `getAddress` of the same release.
 */
export const keyAddresses = {
  bitcoincash: {
    plain: "bitcoincash:qrm7ax4h99cnfgxvcahn658ffhh3wjy09sdknheuh5",
    tokenAware: "bitcoincash:zrm7ax4h99cnfgxvcahn658ffhh3wjy09s2uqfh6g8",
  },
  bitcoin: {
    legacy: "1PbwjuQP3y9F3ZnbbWUvue4zpgkQuSbgD5",
    p2sh: "3K3S2AmwUVYHSKaMmtzsxmfmMts1s9RsXe",
    segwit: "bc1q7lhf4defwy62pnx8du74p62daut53revvqv96s",
    taproot: "bc1pf3nev47234920c5aa24t4yzx8g40ncvzqynezyfxxnzdtpdnyjnshehf0j",
  },
  bitcoinTestnet: {
    legacy: "n47u2xVMrzaVpgGDK5TJjZHKggM7r8CdAm",
    p2sh: "2NAbe5uhy5x3de7CuT2ckaif2aF5BcsxJLf",
    segwit: "tb1q7lhf4defwy62pnx8du74p62daut53revxxhkpr",
    taproot: "tb1pf3nev47234920c5aa24t4yzx8g40ncvzqynezyfxxnzdtpdnyjnsq3px4a",
  },
  bitcoinUncompressed: "1JXJmBA5Pa75WLYpT6WCJcxbGWvHtXyk6f",
  litecoinKeyOne: {
    mainnet: {
      legacy: "LVuDpNCSSj6pQ7t9Pv6d6sUkLKoqDEVUnJ",
      p2sh: "MR8UQSBr5ULwWheBHznrHk2jxyxkHQu8vB",
      segwit: "ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9",
    },
    testnet: {
      legacy: "mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r",
      p2sh: "QdqJHJa9kv3x4AksVMTQAkD3122J1Pbb8p",
      segwit: "tltc1qw508d6qejxtdg4y5r3zarvary0c5xw7klfsuq0",
    },
  },
} as const;

/** `KEY` through ethers 6.17.0: message, `hashMessage`, `signMessage`. */
export const ethereumVectors = {
  publicKey:
    "040947751e3022ecf3016be03ec77ab0ce3c2662b4843898cb068d74f698ccc8ad75aa17564ae80a20bb044ee7a6d903e8e8df624b089c95d66a0570f051e5a05b",
  address: "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826",
  messages: [
    [
      "",
      "5f35dce98ba4fba25530a026ed80b2cecdaa31091ba4958b99b52ea1d068adad",
      "0x68c36703cfae77b264e66cf9587aa39dd76b66ff1317e563b4566d9ea5d8d60e5b9be8c58a324e1dbb424365aa778a2faec2d3f922bf0339cda43d76c492a5ab1c",
    ],
    [
      "This is a longer test message for cryptographic signing operations",
      "e30363a6bebbdf88c11906195f420253bdae8d6cfe1ec1c5fa3bef235bc5718b",
      "0x099d52a5cd3ab8f9a43bb29e1e323fa846898bf85043fe45a345d9a7948813dd71ac7e96df41ccd3d66ff7e23c961f05a82721782aa6b8f5b3c0a8baf55dc1001b",
    ],
    [
      "żółw 🐢",
      "8d43eecb992097c0aebe89bbee97a384f1565c97fac4661ab7ce2b8c4a53fa42",
      "0xc9d2e75a94c028974713fbb611ffc40443b3876cf977fec48cde46d28c291ee52a32ffc4cc81fdfc8ddef247d66a8c1d6accd17bb54966556dfef7883e6b6d921c",
    ],
    [
      "a".repeat(256),
      "5e00ae3038bc416a1354dc7d995adb1cd435ff7dcfc7bfe50a7d3035b6576e54",
      "0x751891552b4523e721b5985083780ab2de24a365618c671a6bdcdda7c3ffa0a03b748e0f1e749dda4d491db1169ecac51dd14d00b9b3a9fd3b7755be0ffffbec1c",
    ],
  ],
} as const;

/** Key 1 through TronWeb 6.5.1: message, `hashMessage`, `signMessageV2`. */
export const tronVectors = {
  address: "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC",
  messages: [
    [
      "",
      "5beedb3d65d99ecaf9857d8695e750cc56278093f4ccbd1cc4e561fc82b1d189",
      "0x5fc8883facaeb9dbebe71ec179c2744f83dc0e4868c6c9a6d63d47b949f33ae4317dc553f28a9c64b06838dc1adf7f24da330394f05e4ea6318d18608293ffe91b",
    ],
    [
      "żółw 🐢",
      "b7a27900510b74e563c19d2d27a7035ffa7824459584701c1b035101c1114e78",
      "0xc767e7e02259fb22b7e54f54782e313a66343c78533385cc31b33582a0ca77130894b6bd0341a77770a25ab3af909e7c3c1e88879797e57a4bdc30c22afdf9031b",
    ],
    [
      "a".repeat(256),
      "96e2d5cbc09c351edbb3980269c1ad387c002a75cbcc0c190ab9c5c1dc469e30",
      "0x7dd4e536adb0bc06cb27ee146f44e9eb7be17084ed5ff0a648dfe180edb54c0a4109b4b0a4d1642267aecfb5dfcc482b1142b743842c80b90ac1d58f18df40441c",
    ],
  ],
} as const;

/** Key 1 through @mysten/sui 2.31.2: message, digest, Ed25519 and secp256k1 `signPersonalMessage`. */
export const suiVectors = {
  ed25519: {
    publicKey: "4cb5abf6ad79fbf5abbccafcc269d85cd2651ed4b885b5869f241aedf0a5ba29",
    address: "0xd0c2c91eda34bbfbaec6cfb9c7bb913e57dab3cbec4018a4b3f5e55531cd63af",
  },
  secp256k1: {
    publicKey: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    address: "0xd4c3524e6642b2e54945c02378024f822ac3f80b0870a5f95f06e68a61890a6c",
  },
  messages: [
    [
      "",
      "8c039ff7caa17ccebfcadc44bd9fce6a4b6699c4d03de2e3349aa1dc11193cd7",
      "6bc078f207deeabc4af04577c90a5421d75a690103e2d05f570935ff5d6e20154a70ffc0e1509e41579ab21a181005263b5262cea4ab1eb0545dd313ee38200e",
      "808c7c786b87342dd8b2d6897707acb5e6730893a1f7b099310010a28cfc529d2c7c4f38f8bb93f0527052e37d88da1b3ec26d456ebf8b596e4254715a55b7e8",
    ],
    [
      "żółw 🐢",
      "276ae078c862bd0ba7a528c36f37297335bfbb4c1c5d27c95fd0f9711aefc012",
      "f1fe5a849bca9a67133397cff17d4079e155005ce38b53c17285d67bcda0e81b84b418c195d419495d7832a0fa590293dfa9ccd1f1915850f73669d14898da06",
      "7e2379b525bbc563b3cc1580fe6588fc789cf3777c2360ceffd2b144156e034e7516850d3f5839fb1437b66fef7a20b236cc22898e7e1ca8239245333c1b4907",
    ],
    [
      "a".repeat(256),
      "5488dc294edbb02a0a9105597a4ebf0c14f12aaf7fb67897103a835993055577",
      "8b7ac04d371ce61185c3cdccab95bbc86409c07ccb3ac687879d3dbef63bb3aaf844458467e451517246c74f8ce5f623f2599c7fa662494172d072d09e77f20d",
      "63b2c7172fc7148d670e12b950d09398b01bf067486527170d09d051027db14b3679dc4ebc4cdde544d75b8d90722639049785f29b361c8d381ae141269e5f20",
    ],
  ],
} as const;

/** `sign` from ripple-keypairs 3.1.0 over the UTF-8 of the message. */
export const xrplVectors = {
  message: "Hello, XRPL!",
  secp256k1: {
    privateKey: KEY,
    publicKey: "030947751e3022ecf3016be03ec77ab0ce3c2662b4843898cb068d74f698ccc8ad",
    address: "rPbAjuQPsy9EsZ8bbW7vuehzFgkQuSbgDn",
    signature:
      "3044022046dd48c3be34085bcb8d7be30b9ffb606b76b0e57e68b4ad29055da6d97f19e0022079b9fd73393c0c58c548fb8beaf56fc0c9dad212eb570db757d77891b35974a8",
  },
  ed25519: {
    privateKey: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    publicKey: "edd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    address: "rGoMvPW8NFU9vkcAQVuFj9buMLjxhxRsVS",
    signature:
      "9868a85b8b76eba315c116ab5fe9213ad00e0b873dc9c7fd596362eabe02ecb14534dcf32ca886fae54558a8a78b80e73d8fe7e36c4a0de4297ea08c407dd800",
  },
} as const;

/**
 * `signAmino` of @cosmjs/amino 0.39.0 over `makeADR36AminoSignDoc` from @keplr-wallet/cosmos
 * 0.13.41, which `verifyADR36Amino` accepts.
 */
export const cosmosVector = {
  privateKey: "c4a48e2fce1481cd3294b4490f6678090ea98d3d0e5cd984558ab0968741b104",
  publicKey: "024f4e2ad99c34d60b9ba6283c9431a8418af8673212961f97a77b6377fcd05b62",
  address: "cosmos19rl4cm2hmr8afy4kldpxz3fka4jguq0auqdal4",
  osmosisAddress: "osmo19rl4cm2hmr8afy4kldpxz3fka4jguq0a5m7df8",
  message: "cosmos me",
  signature:
    "01eb03d69c0e8ca0147939c00975c1078fbff0c3978848671fde7224ded0924556492b91ec2a8882181ef7b75c33b6f3e1d56b5512e3052abcbbdb0f44b3fbfb",
} as const;

/**
 * The EIP-155 example key as an Injective account: the doc of `makeADR36AminoSignDoc` through
 * Keccak-256 and `signDigest32` of @keplr-wallet/crypto 0.13.41, which `verifyADR36Amino` accepts
 * under `ethsecp256k1`.
 */
export const injectiveVector = {
  privateKey: "4646464646464646464646464646464646464646464646464646464646464646",
  publicKey: "024bc2a31265153f07e70e0bab08724e6b85e217f8cd628ceb62974247bb493382",
  address: "inj1nk9x9ajk4rgkzhqjjn7hr6w0k0jg2kj0knl55v",
  message: "żółw 🐢",
  signature:
    "78Qmc5PgHgIHYIt2f+gdPFv4iKqGSLHMIjtDZoDogndBVSQAaV5aC+dmjUnGdFrwUMKzkSCiLoTCFcR43KmhYA==",
} as const;

/**
 * The EIP-155 example key through ethers 6.18.0: message and `Signature.compactSerialized`, the
 * form of EIP-2098. The top bit of s is clear for v 27 and set for 28.
 */
export const compactVectors = {
  address: "0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F",
  even: [
    "a",
    "0xbe256f2dd5e33bd9b0c0c098062affa3ca7bc2cf2ffd76bad7ce275d7385c7a926c651bbcb2a59315c00f34720d9cbe697472efa9b22c66e96a22c869417ea89",
  ],
  odd: [
    "b",
    "0x5a61bdb68d652b7c3993397d222d378482f661cbdabaa1311eaff3e0e455d14b9b0792242c8d3b162a03656e671831b3c89c6e51e93a7deab75d72e410003c20",
  ],
} as const;

/** Key 1 through @stellar/stellar-sdk 17.1.0: message, SEP-53 digest, `signMessage`. */
export const stellarVectors = {
  publicKey: "4cb5abf6ad79fbf5abbccafcc269d85cd2651ed4b885b5869f241aedf0a5ba29",
  address: "GBGLLK7WVV47X5NLXTFPZQTJ3BONEZI62S4ILNMGT4SBV3PQUW5CTECA",
  muxedAddress: "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAAJLK",
  messages: [
    [
      "",
      "b3948f32c6969cad88be428667e118f83f7e47f8773388c46f488eaeb505aec4",
      "789e3e2dad8e219d8509f671936f92c439b5d69748fef515d2544487138591c57dbce49cfd372a584e8556d4b142a4c42fc3853a4055968f13451d488ae83503",
    ],
    [
      "żółw 🐢",
      "456be91a6a7c1e05eb0fc7fd161f8ab730a6304125ed32b5d52efa9ad43107b1",
      "afbe82ba9f17ecf977f0affbb44262aaa14ff37588b32486418672bae53172e39fd6c2746d76694d9f87925e40b47d5379f02a6d0d8fe99b8f14b6b197a31607",
    ],
  ],
} as const;

/**
 * @polkadot/keyring 14.0.3 `pair.sign` and @polkadot/util-crypto 14.0.3 `sr25519Sign` with one
 * key, over the message in `<Bytes>` and over the bare one. Addresses are SS58 0, 2, 42 and 16383.
 * `typed` comes from `withType: true`, which puts the number of the curve in front.
 */
export const polkadotVectors = {
  privateKey: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  message: "polkadot me",
  ed25519: {
    publicKey: "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    addresses: [
      "15sND1xy2556eoAx6eGV6zkURiPJ9T9qJ8XMDHsYTuZezp7f",
      "HSgj13mnepYxuysui2XroHKigftFpQsg1dcSfA9PckdZJW4",
      "5Gw54ghuAHodDGAS91DUxqvKa6PeT9bhDdns3ztBupY8pSyn",
      "yNaCRxx8uFM7AMC4JC63m7Z3Me46RXfLrAK3ZYc4FCJHChaHn",
    ],
    signature:
      "ec1243a0b17815594d3861eaba1466f16d5bd4abcc98d896e929d34bbb8e74a6f0118ddf2acf8a3e380e354afe4b36e227a62b333f186ac114ccf1ce9ae4bb0a",
    rawSignature:
      "0ab7805c530acb020497cbabcdf76502645f5b3fb0a59a7bbda82e92fd24e98f67850719842c6b0bf366aeea4e0547ebce848e58c3a4a40c1b3ccf2bffe2a50d",
  },
  sr25519: {
    publicKey: "44a996beb1eef7bdcab976ab6d2ca26104834164ecf28fb375600576fcc6eb0f",
    /** The mini secret above, expanded into the 64 bytes schnorrkel signs with. */
    secret:
      "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f9b4f0afe280b746a778684e75442502057b7473a03f08f96f5a38e9287e01f8f",
    signature:
      "de7354dc0d010f1aa260476d6a609a5001b2b0a878b1b693d33c16f9c25287002a9a9e3c50bd78ec65a5d3bfa43d98e34e624adb94188c87aa93a491ddfcd18f",
    rawSignature:
      "48f5f8285b16cdf6025500c4680efc572f02ef6b3f388f66bbd37fe20e5eec5669cc0c0657a5c25e89493e3c78667778c00d4b51ce3566fdab794e30ca260589",
    typed:
      "01acbd11bc71cb41b8b8e9f35d6cf646201a774d14b54342ae6063065118834d380314399427aae430c8dac2d732c75099fcfb4ef3ce92cabf21615c75919e398d",
  },
  ecdsa: {
    publicKey: "028db55b05db86c0b1786ca49f095d76344c9e6056b2f02701a7e7f3c20aabfd91",
    address: "16HTYnZtnBsjPjdXk95ytZDD7AxQ84WsBBTMrpLQdZvb7qGM",
    signature:
      "d81ae98cba2fc2ab0f7675486dd9d5d88c2d51d2a5af95aa9fdd988ada0d44991fcb29fc163af08d4411d7708f695b42fdd442f0e045813afa805bed697bd2fb00",
  },
  /** The ed25519 key over a message that opens like `personal_sign`, which nothing wraps. */
  ethereum: {
    message: "\u0019Ethereum Signed Message:\n2hi",
    signature:
      "07f9a6f6d9a2c81634db8116f130f283c0f6246eb5eba5c40a1dbe4d707a0c5b3fcbe418a8b29ce846bee021b16dd32b8882a6b6974fcbfc25aa47e53883c506",
  },
  /** The ed25519 key over `inner`, which `signatureVerify` also takes for `<Bytes>inner</Bytes>`. */
  inner:
    "f2c482a7330c950cb8eaa3f8e1c36698b39ff1e0c3a9e8ec903a283846b5e34235d2a4425d7407e044575b157e3ee1ed5315b4be420ba2f4698fd2fa2cc8b908",
  /** `subkey inspect` of the dev phrase at `//Alice`, as the Substrate docs print it. */
  alice: {
    seed: "e5be9a5092b81bca64be81d212e7f2f9eba183bb7a90954f7b76361f6edb5c0a",
    publicKey: "d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d",
    address: "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY",
  },
} as const;

/**
 * Raw Ed25519 over the message bytes: @solana/web3.js 1.98.4 with tweetnacl 1.0.3, near-seed-phrase
 * 0.2.1 with tweetnacl 1.0.3, and @ton/crypto 3.3.0.
 */
export const ed25519Vectors = {
  solana: {
    privateKey: KEY_ONE,
    publicKey: "4cb5abf6ad79fbf5abbccafcc269d85cd2651ed4b885b5869f241aedf0a5ba29",
    address: "6ASf5EcmmEHTgDJ4X4ZT5vT6iHVJBXPg5AN5YoTCpGWt",
    message: "żółw 🐢",
    signature:
      "8246ac7fd8fe6b7ee71695b9a8f4590b7d397ba2612e88503f8dcc6d357fb1609a71954ed7a33d578ff9a1d0d9d616460c248069e55d0f6fec856764ad6f880b",
  },
  near: {
    privateKey: "0c158d858a52316667d03d1d04aad51b3b542cd705215810629b78c501492fba",
    publicKey: "5510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee412",
    address: "5510e2b44cae6eb807e3e0e45d579dda058c274abcba15e5cb84636f5d1ee412",
    prefixedKey: "ed25519:6j4b6zUaty6fD1awqcGCCU9JYGCWYUgdJhQrzfZhqE25",
    message: "near me",
    signature:
      "5d5bac2d9f2457d2f3de4b2d1d8e82cec5b3f079cc629fdddcba5ddf259963ff007ae06716761d7c7722728c8502d0df2839dc115702d1068a254806f4db3203",
  },
  ton: {
    privateKey: "8d563095269157517b883bb4f765ddfceec30bb9d6d227170e898fa9e1faade2",
    publicKey: "fa86305ed66920ddc1b041db6ba756147b7e627d5bcffbe5cd2bfd0039fa9152",
    address: "UQDxrCm53vVUKOIgj1f3IiyjLDYLvaBR9-D5ZxVdH5nXVMEH",
    message: "ton me",
    signature:
      "f6e6cd61ba930581e5a24e5ef30c4e511b2f93c4e67e634ac3b5609ebc833814f042e73c6bf0336b7ae6a316e5d8259330d57975c03972865c5e7339b0fea105",
  },
} as const;
