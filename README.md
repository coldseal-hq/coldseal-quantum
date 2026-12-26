# coldseal-quantum

Post-quantum accounts for [Coldseal](https://coldseal.xyz): a hash-based XMSS key owns a Solana account that can deposit, trade and withdraw on the Coldseal devnet markets.

**Status:** live on devnet, test tokens only. **Not audited.** Command line only; the web app uses ordinary wallets.

Devnet program: [`2nQYj3yWUBUhvDszHCX2FPMxV3321XGBHEiZTScePjTT`](https://explorer.solana.com/address/2nQYj3yWUBUhvDszHCX2FPMxV3321XGBHEiZTScePjTT?cluster=devnet)

A complete devnet run, every action authorized by XMSS signatures:

| Step | Transaction |
|---|---|
| Sealed a 0.5 SOL long | [view](https://explorer.solana.com/tx/4ZQqh7myPqfPMvnEz9kr5icbosLBhs63y1fF9cXTuCUvaHUBpXV1EEjCW1UGW2EhpE2RCnv5QyqvoAM2qCpCwWpA?cluster=devnet) |
| Revealed it | [view](https://explorer.solana.com/tx/21p6aiqaoKqHPwpFZJZUY9cZnYziz93GPh3QL6dF4LRYCfNLMKMaHSD8ZH4AG9wCdQ2oS9CtaFfUxi7sdyXJStPo?cluster=devnet) |
| Revealed the closing order | [view](https://explorer.solana.com/tx/sWtYdnRsv86DXADxNWdNS967jP9hW3hLmngdqPm7VMTq2yXB4ZrkqELsaqvSkERqhuSTQYai5Pm5pfztdjvWbH7?cluster=devnet) |
| Withdrew collateral | [view](https://explorer.solana.com/tx/4HyLh3GV7SNugfzMbvvBJwEuGxjWtNRDN9hcnnXURRYjhoWPaUubrAKJWPqEuGxrV6j63KGKT9GY7dXnPGxngaiL?cluster=devnet) |

## How it works

1. **Register** an XMSS public key. It gets a program address, the *authority*, that holds funds.
2. **Sign** an instruction with the XMSS key, off chain.
3. **Upload** the 1,037-byte signature in two pieces (it does not fit beside the instruction in one transaction).
4. **Execute.** The program verifies the signature and calls the instruction with the authority as signer.

The ordinary wallet that pays fees can delay or drop a signed instruction, but cannot change it or move the funds.

See [docs/position-accounts.md](docs/position-accounts.md) for the rules and limits.

## Build and test

Needs Rust 1.89 or later, the Solana CLI and Node 20 or later.

```sh
npm install
npm run build
COLDSEAL_SO=../coldseal-program/target/deploy/coldseal.so npm test
```

## Run on devnet

```sh
export PAYER_KEYPAIR='[...]'   # devnet-only wallet with a little SOL
npm run demo:devnet
```

The XMSS key is written to `.keys/`. **Never copy it, restore an old copy, or delete its lock file:** signing twice with one leaf can let an attacker forge signatures.

## Credits and license

Signature scheme and verification: [solana-xmss](https://github.com/blueshift-gg/solana-xmss) by Blueshift (MIT, unaudited). This repository contains no cryptography of its own. [Apache-2.0](LICENSE).
