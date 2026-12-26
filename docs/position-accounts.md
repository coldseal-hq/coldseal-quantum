# Post-quantum accounts

## Why

Solana wallets sign with Ed25519, which a large enough quantum computer could break. Here, ownership of funds and positions depends on hash functions instead.

## Signature scheme

[solana-xmss](https://github.com/blueshift-gg/solana-xmss): a tree of 256 one-time keys over Keccak-256. It is not RFC 8391 XMSS, and it is **unaudited**.

| Property | Value |
|---|---|
| Signatures per key | 256 |
| Public key / signature | 41 / 1,037 bytes |
| Compute for an execute transaction, measured on devnet | 62,000 to 75,000 units, including the Coldseal instruction |

## What gets signed

`sha256` over: a domain tag, this program, the state account, an expiry slot, the target program, every account with its writable flag, and the instruction data. Changing any of these breaks the signature.

## Rules enforced on chain

- Leaves only move forward, so a signature runs once.
- Skipping leaves is allowed, so a failed or expired transaction never locks the key.
- The last leaf can only rotate to a new key.
- Only the authority signs the inner instruction.

## Cost per key

A trade needs a commit and a reveal, so opening and closing a position uses four signatures. Rotate before the key runs out.

## Limits

- **Upgrade authority.** This program and the Coldseal program can be upgraded by an Ed25519 key. Whoever holds it can change the rules, so protection is not post-quantum until upgrades are removed.
- **Fees and consensus** still use classical cryptography.
- **Not private.** The fee payer is visible and can be linked. There is no relayer service yet.
- **Unused signatures.** A signed instruction that has not run can still be submitted by anyone who has it, until it expires or a later leaf is used.
- **Key reuse.** Rotating back to an earlier key would reopen used leaves. Always rotate to a new one.
- **Signer state.** The key file records spent leaves. Losing it loses access; restoring an old copy is unsafe.
- **Faucet.** It pays wallets only, so test tokens are moved to the authority from a wallet.
