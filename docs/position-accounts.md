# Post-quantum position accounts

**Status: design. Nothing here is integrated into the Coldseal program.** Positions on devnet belong to ordinary wallet keys.

## Why

Solana wallets sign with Ed25519, which a large enough quantum computer could break. Coldseal aims to give each position its own hash-based key.

## Candidate

[XMSS for Vector](https://github.com/blueshift-gg/vector-xmss) by Blueshift, a third-party project its authors mark as **unaudited and not deployed**. Figures from its README, read in December 2026:

| Property | Value |
|---|---|
| Signatures per key | 256 |
| Signature size | 1,037 bytes, against 64 for Ed25519 |
| Compute to verify | 38.0K units, including the key advance |
| Transaction format | needs V1 transactions |

## Intended shape

1. Opening a position creates a Vector account controlled by a fresh XMSS key.
2. Every action on the position is authorized by that account.
3. A relayer pays fees, so the main wallet does not appear.
4. Before the last leaf, the account migrates to a new key.

## Signer rules

Using a leaf twice can let an attacker forge signatures. The library in `src/` models these rules:

- Save the leaf as used before signing.
- Keep one signature in flight. If it is dropped, send the same bytes again.
- Keep the last leaf for migration.
- Never restore an old copy of the signer state.

## Open problems

- **Deadlines.** A sealed order today names its batch. A signed commit that misses that batch fails for good, and the leaf cannot safely sign a replacement. One proposal is for the program to assign the batch when the commit lands.
- **Two signatures per order.** Commit and reveal each need one, so a key covers at most 127 sealed orders before migrating. Allowing anyone to submit the reveal data, checked against the hash, would avoid the second signature.
- **Relayer trust.** A relayer can delay or refuse. More than one is needed.
- **Partial protection.** Fee payments and Solana consensus still use classical cryptography.
