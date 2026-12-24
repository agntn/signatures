/**
 * Monero seeds and the wallets behind them. The first two seed the wallets of Monero's own
 * `tests/functional_tests/transfer.py`, which asserts both addresses; monero-python 1.1.1 gives
 * every key and the third seed, whose 32 bytes need reducing mod l before they are a spend key.
 */
export const moneroTestVectors = {
  wallets: [
    {
      seed: "velvet lymph giddy number token physics poetry unquoted nibs useful sabotage limits benches lifestyle eden nitrogen anvil fewest avoid batch vials washing fences goat unquoted",
      spendKey: "148d78d2aba7dbca5cd8f6abcfb0b3c009ffbdbea1ff373d50ed94d78286640e",
      viewKey: "49774391fa5e8d249fc2c5b45dadef13534bf2483dede880dac88f061e809100",
      publicKey:
        "1b3bd040020d3712ab84992b773d0a965134eb2df0392fb84af95de8a17be2ab231c9bf8341c6a870d92e3fb98063a90a355fb8dbf74a8561b9d7f9273247e99",
      address:
        "42ey1afDFnn4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfJJQAWDm",
    },
    {
      seed: "peeled mixture ionic radar utopia puddle buying illness nuns gadget river spout cavernous bounced paradise drunk looking cottage jump tequila melting went winter adjust spout",
      spendKey: "609ae8e228a871c37b61292ff898dd144db5d784804cc4a971bf74aff3acb70a",
      viewKey: "3c2afc906377b0c596136916726e904719350eb9535e286afa703641dd6a7f03",
      publicKey:
        "47335f3ceae62690c602dc20cdb6bd461dfb409f7322844e0092dbb4000c796cb8954f72ccc4bf16d93600d0cfba6be32def0ca114bf7147c20c42769bef4cfc",
      address:
        "44Kbx4sJ7JDRDV5aAhLJzQCjDz2ViLRduE3ijDZu3osWKBjMGkV1XPk4pfDUMqt1Aiezvephdqm6YD19GKFD9ZcXVUTp6BW",
    },
    {
      seed: "satin upcoming females later roared ultimate cajun adjust unnoticed peeled roped hiding else gifts dwindling cell vipers last evenings king uneven richly icing dime evenings",
      spendKey: "dbf4e305f122f008f7974c3f33d9deaa825833e4d7ec398901e1066e47d9a70c",
      viewKey: "0ed7791d24f68dc33963e85ec09578c67ae622cf1f3492333edc0d335ee70105",
      publicKey:
        "37dd88ea7a906e28f7c60edbb8a21b622263756379c0e4969d4b3813641042753d8634feac744a0c8d120c65419d6f923320dc70d257e241cb039ed01b1e16dc",
      address:
        "43jtzqTMD257rSVsdtJznEHR2WEHumEF5SC9czE81qYmLcNvmk8gu5j36m8ugiJ7oLRTKauM4q8YqC1GwFiMWiZjRqB4QQo",
    },
  ],
  /** The 32 bytes the third seed spells, which reduce to its spend key. */
  unreducedKey: "f7e369612dc8cc2903f2e7e2a28f52a5835833e4d7ec398901e1066e47d9a7cc",
  /** The third wallet on the other two networks, from monero-python 1.1.1. */
  testnet:
    "9uHSV67cVPB7rSVsdtJznEHR2WEHumEF5SC9czE81qYmLcNvmk8gu5j36m8ugiJ7oLRTKauM4q8YqC1GwFiMWiZjRucrqXt",
  stagenet:
    "53ww5gNJrdB7rSVsdtJznEHR2WEHumEF5SC9czE81qYmLcNvmk8gu5j36m8ugiJ7oLRTKauM4q8YqC1GwFiMWiZjRqLYV4u",
  /** The first wallet in monero-wallet-cli 0.18.5.3 offline, account 1 from `account new`. */
  subaddresses: [
    {
      account: 0,
      index: 1,
      address:
        "84QRUYawRNrU3NN1VpFRndSukeyEb3Xpv8qZjjsoJZnTYpDYceuUTpog13D7qPxpviS7J29bSgSkR11hFFoXWk2yNdsR9WF",
    },
    {
      account: 0,
      index: 2,
      address:
        "85M4M1RVRcoEeC8sdSxN1ef6GhQYChSfKPWkB4FLKYJiSWuMXXT4Ewv8BHCRzSJB4ZYvXUcFxN4DPcVu6uwoPNRvQ1QwaXB",
    },
    {
      account: 0,
      index: 3,
      address:
        "862oiydSvvBUynhpD6peZZFGDJM2QRskfckUMUgkZJPKXodj1qC8kcFRgc9iDEB68XfDGUvDKBy7h5ikYEbfP2upBK9oVXS",
    },
    {
      account: 1,
      index: 0,
      address:
        "82pP87g1Vkd3LUMssBCumk3MfyEsFqLAaGDf6oxddu61EgSFzt8gCwUD4tr3kp9TUfdPs2CnpD7xLZzyC1Ei9UsW3oyCWDf",
    },
    {
      account: 1,
      index: 1,
      address:
        "87qyoPVaEcWikVBmG1TaP1KumZ3hB3Q5f4wZRjuppNdwYjWzs2RgbLYQgtpdu2YdoTT3EZhiUGaPJQt2FsykeFZbCtaGXU4",
    },
  ],
  /** `integrated_address 1234567890abcdef` in the same wallet. */
  integrated: {
    paymentId: "1234567890abcdef",
    address:
      "4CMe2PUhs4J4886T7196doS9GPMzexD9gXpsZJDwVjeRVdFCSoHnv7KPbBeGpzJBzHRCAs9UxqeoyFQMYbqSWYTfSbyvqonpbf2Tzcs8kx",
  },
  /** The third wallet's subaddress 0/1 and integrated address on the other two networks. */
  networks: [
    {
      network: "testnet",
      subaddress:
        "BYS42uwVgwZbpA4rSbcEmPJWrjdf72NjvPb1YynYBQQRgXo2R9QeKkDf6mY3K9eCJa3KsPEfHffVVMqRV6q9ympAGXTHcyQ",
      integrated:
        "A4z7Vtw76eh7rSVsdtJznEHR2WEHumEF5SC9czE81qYmLcNvmk8gu5j36m8ugiJ7oLRTKauM4q8YqC1GwFiMWiZjdoxzmtesLagU3fNDzf",
    },
    {
      network: "stagenet",
      subaddress:
        "72Vtf7qBGibbpA4rSbcEmPJWrjdf72NjvPb1YynYBQQRgXo2R9QeKkDf6mY3K9eCJa3KsPEfHffVVMqRV6q9ympAGUKLdrp",
      integrated:
        "5Dec6VBoTth7rSVsdtJznEHR2WEHumEF5SC9czE81qYmLcNvmk8gu5j36m8ugiJ7oLRTKauM4q8YqC1GwFiMWiZjdoxzmtesLagU3WcADY",
    },
  ],
  /** The first wallet, signed by monero-wallet-rpc 0.18.5.3 offline with each key. */
  signatures: [
    {
      message: "",
      spend:
        "SigV2cv8FCMnUtnA7aoxmEgBXJ77tkGrgUDVQ1RRdqErstNciUm9RtVUfMTPM7FvG4h8qRzFh2CfKPpFoJa2jJQ7twNVQ",
      view: "SigV27CecJ9SRTUkHhddJ1hF1hs9icZFzLWDKabJUommFWJjz5VFBy1VkTnY96EoaZRz8ffe3HSFmRoGAm1EEvvX3SBKA",
    },
    {
      message: "foo",
      spend:
        "SigV28r6htFqF3fA4brb5tVALH661nNdrpfociHRduyn29JYpSJ2b9jUudSNbziPuGkQfiS4idjLzHHxrfKs6kC8vgEPj",
      view: "SigV2EZ876jFfcH2c1Tp3Ab4chVFQAHASPnmvAAtXhGiwLKWpjP4Wn9W56wuSJMUopbsDfrciUxnSXANs65CWdBHrPtkX",
    },
    {
      message: "Hello, Monero!",
      spend:
        "SigV2PproHWU9i39h952yKpKeeqCS9xtWUHyM1eN7PzJQ3PB5CYypJcCF7TQ7MjR6EWSbPY6ppBC4JcGKPP3XJTLBdwFh",
      view: "SigV2WePQ4kTL63U5G4X4t8dXzMHN6ruMsJAJyTLNtASF5QT7UFaK123B4D8f2jn2UUAaWwDexkv42mfUPgUTEG82NmJ8",
    },
  ],
  /** 180 bytes signed with the spend key, so the length takes two varint bytes. */
  longSignature:
    "SigV2214KH3PV6gV5Uv7TVqaM5AcdbUu9eb2Nw7M2JkSf1hvmGLUv61mcWAebN7DqfjHwagRZPx7uBjFHnUeiwqbTkMxf",
  /** `foo` signed by subaddress 0/1 with its spend key. */
  subaddressSignature:
    "SigV2gRZmdDjNykzM5yqHcgGCkZ7Gq1b7GvTUA856kNdMnpbtRrfDRkTNFi7dBLybu17dKuiSDodJc58e2bbWWDbaSKkJ",
  /** `foo` signed by subaddress 1/2 with its view key, monero-wallet-rpc 0.18.5.3 `sign`. */
  subaddressViewSignature:
    "SigV2KqesfU8aQdC2Yc3j3GFsKBJkUgjXVY9uj5qJYM3HkdZyBRRsCXV2eZ64CroD9hEgrcdugEA9EVc2Bj7wzUhYW688",
  /** `foo` as SigV1, built here; monero-wallet-rpc 0.18.5.3 `verify` reads each as version 1. */
  v1Signatures: {
    spend:
      "SigV1Uapq9n2aczWHPUbgTTsfVJKMymGAMNhhbd6tGYFaUSrZSzaaTHYDnD7UHxtVkvfUE67B4cpNSpHFidkZGQbFQApe",
    view: "SigV1VnKqbtVFYW24r2ueSwQaNLVVR15Qmyc4iLSKgLCfe1WkBevpKsPrY2x4tNbrr7mWDf9V2eErf4md4ZbfKT7MzmR3",
  },
} as const;
