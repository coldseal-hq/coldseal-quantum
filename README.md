# coldseal-quantum

The design for post-quantum position keys in [Coldseal](https://coldseal.xyz), with a small Rust model of the rules a signer must follow.

**Status:** design only. Not integrated, not audited. This repository contains **no cryptography**.

- [docs/position-accounts.md](docs/position-accounts.md): the design, the third-party candidate and open problems
- `src/lib.rs`: leaf bookkeeping for a 256-signature key

```sh
cargo test
```
