# Coldrattle

A quantum-safe Solana vault, proved in [AnTT](https://github.com/anthropics/rattle) (the proof checker of Anthropic's Rattle) down to the sBPF bytes that run onchain.

Funds sit in an account that only a hash-based (Winternitz) one-time signature can move. Hash-based signatures stay secure against quantum computers, because they rely only on SHA-256.

**Status: work in progress, experimental, unaudited.** Do not hold real funds in it.

## How it is built

Coldrattle is written in the handler language `Prog` of [svm-antt](https://github.com/aeyakovenko/svm-antt), whose compiler to sBPF v3 is proved correct (`compile-ok`). Coldrattle adds what a hash-based vault needs on top of it, and proves the vault's own rules.

## Check the proofs

Every push runs `antt check` on GitHub Actions against pinned commits of Rattle and svm-antt (see `.github/workflows/check.yml`).

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
