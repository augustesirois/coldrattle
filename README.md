<p align="center"><img src="docs/banner.png" alt="Coldrattle" width="100%"></p>

# Coldrattle

A quantum-safe Solana vault, proved in AnTT (the proof checker of Anthropic's [Rattle](https://github.com/anthropics/rattle)) down to the sBPF bytes it deploys.

Funds sit in a program-owned account. Only a Winternitz one-time signature (WOTS) can move them, and a WOTS signature uses nothing but SHA-256. A quantum computer does not break it the way it breaks ed25519.

**Status: experimental and unaudited. Do not hold real funds in it.** Coldrattle is strict sBPF v3. Devnet, testnet and mainnet do not have the sBPF v3 feature active yet, so it runs only on Edgenet, a test network (see "Live on Edgenet" below). Its bytes are also tested in LiteSVM (below). The proofs are complete for the rules listed below. Each rule rests on the trusted base listed further down, and the cryptography itself is not proved.

Coldrattle is built on [svm-antt](https://github.com/aeyakovenko/svm-antt) by toly (Anatoly Yakovenko). svm-antt supplies the sBPF v3 machine model, the handler language `Prog`, its compiler to sBPF, the proof that the compiler is correct, and the ELF writer. Coldrattle adds two statements, `sha` and `cpi`, together with the proofs that their compiled code is correct. It then writes the vault in that language and proves the vault's rules. svm-antt is used unmodified, pinned at `4011cc5b4ac378bac4e167ef31785d77158c153c`.

## How a vault works

| step | who | what |
|---|---|---|
| create | anyone | a System `create_account` of 48 bytes, owned by the Coldrattle program, at a fresh address |
| init (op 0) | the vault address, signing once | stores the magic `coldvlt1`, counter 0 and the first commitment (32 bytes) |
| deposit | anyone | a plain System transfer to the vault |
| spend (op 1) | anyone holding a valid WOTS signature | moves `amount` lamports to the recipient, stores the next commitment, counter + 1 |

Vault data (48 bytes): `[0,8)` magic, `[8,16)` counter (u64 LE), `[16,48)` commitment.

Spend instruction: accounts `[vault (writable), recipient (writable)]`. Data, 857 bytes: `1 ‖ amount (u64) ‖ next commitment (32) ‖ signature (34 × 24)`. A spend transaction is 1,133 bytes, under the 1,232-byte limit.

The ed25519 key of the vault address is used once, for init. After that it has no power: the account is owned by the program, and the program refuses a second init (rule d).

### The signature scheme

These are the definitions in `src/Wots.antt`. `tools/wots.py` is a second, independent implementation in Python:

* chain step: `F(vk, tw, x) = SHA-256(vk ‖ tw ‖ x)[:24]`. Here `vk` is the vault address and `tw` is a u64 tweak `(c·2^16 + 256·i + j) mod 2^64`, built from counter `c`, chain `i` and step `j`.
* message: `SHA-256("coldrat1" ‖ vault ‖ recipient ‖ amount ‖ next commitment ‖ counter)`.
* 34 chains of 255 steps (w = 256): the 32 digest bytes plus a 2-byte checksum `Σ(255 − byte)`.
* commitment: `A_34`, where `A_0 = 0` and `A_{i+1} = SHA-256(end_i ‖ A_i)`.

**Each key signs once.** The program forces a new commitment on every spend (error 13 if it is unchanged), and the signed message includes the counter. It cannot see the signer's seed. A wallet must never sign two different messages at the same counter, for example re-signing with another amount after a dropped transaction. If it does, it leaks key material.

## What is proved

Every theorem below is admitted by `antt check` with no holes and no axioms. The check runs on every push (`.github/workflows/check.yml`). Statements are about `runC S e vault db`, the result of the vault program on instruction `e.ix` and accounts `db`. The rules also assume that account keys are below 2^256 and balances below 2^64 (`KeysOk`, `LamOk`); in `coldrattle` both follow from svm-antt's `WfX` and lamport hypotheses:

| rule | theorem | in plain words |
|---|---|---|
| bytes | `cold.Cert.coldrattle` | The sBPF code `compileC vault` (the `.text` of the deployed file) halts on every instruction and account set that meets svm-antt's hypotheses. It either returns 0 with exactly the accounts `runC` computes, and those obey the rules below, or it returns the error code that `runC` returns. |
| a | `cold.Rules.rule-a-signature` | A spend succeeds only if `wotsOk` accepts the signature, against the stored commitment, on exactly (vault, recipient, amount, next commitment, counter). |
| b | `cold.Rules.rule-b-effects` | On success the vault loses exactly `amount` lamports and the recipient gains exactly `amount`. The vault's data becomes `counter + 1` and the next commitment, and its owner stays. The recipient's data and owner stay. Every other account is unchanged. |
| c | `cold.Rules.rule-c-failure` | A failed run changes nothing: the runtime's commit, `svm.Account.outcome`, keeps the accounts. |
| d | `cold.Rules.rule-d-no-reinit`, `rule-d-spend-needs-init` | A success on an initialized vault was a spend, never an init. A spend needs an initialized vault. |
| e | `cold.Rules.rule-e-counter` | A spend raises the counter by exactly 1 and stores a commitment different from the old one. |
| f | `cold.Rules.rule-f-spend`, `rule-f-init` | A spend conserves lamports: the vault's loss equals the recipient's gain, and the vault keeps at least the rent-exempt minimum. An init moves no lamports. |

Behind them:

* `cold.Rules.vault-ok`: any success is an init (`InitOk`: every check passed, `db' = Inited e db`) or a spend (`SpendOk`: every check passed, the signature verified, `db' = Spent …`).
* `cold.Spend.verify-ok`: the 34-chain verifier computes `wotsPk` of the spec (`cold.Fold.phases`) and compares it with the stored commitment. `cold.Spend.msg-ok` shows the digest it runs on is `Wots.msg`.
* `cold.CompileC.compileC-ok`: the compiler from CProg (svm-antt's `Prog` plus `sha`) to sBPF is correct. It builds on svm-antt's `cp-ok` and adds `cold.ShaBlock.cp-sha` for the `sol_sha256` call and `cold.CorrectC.cpc-loop` for loops over CProg bodies.

## What is trusted

| part | what is trusted |
|---|---|
| AnTT kernel | the proof checker |
| svm-antt's model | the sBPF v3 semantics, the loader's input image (`Serial.image`), the input-region permissions, the runtime commit (`outcome`), and the ELF writer (the theorem is over the instruction list; svm-antt tests its ELFs with LiteSVM, and so does Coldrattle) |
| `WfX`, lamports < 2^64, `CfgOk`, `HostOk` | svm-antt's hypotheses on the loaded program and the host, as in svm-antt |
| `HostSha` (`src/ShaBlock.antt`) | Coldrattle's one added hypothesis: the `sol_sha256` syscall, called the way the compiled code calls it, returns 0 and writes `S.h` of the slice at the given address, changing nothing else |
| `S : Sha` | SHA-256 is an abstract function; the proofs use only that its output is below 2^256 |
| cryptography | not proved: WOTS security, SHA-256 preimage and collision resistance |
| post-checks | Agave checks after the program exits (balance, debits from owned writable accounts, credits to writable ones) are not in the theorem; rules b and f show the vault's single lamport move meets them |

## Numbers

| | |
|---|---|
| program | `coldrattle.so`, 81,120 bytes, strict sBPF v3; sha256 `d7336a3f4ef8836594ceeb8c65cec2e9fa9f86a70971b2a7001049f616b9c6e4` |
| spend transaction | 1,133 bytes (legacy), 857 bytes of instruction data |
| compute, spend | `134 × hashes + 149,888` CU, which fits the four measured spends exactly |
| hashes per spend | `255 × (⌊S / 256⌋ + 2)`, `S = Σ(255 − byte)` over the 32 digest bytes, `S ≤ 8,160` |
| worst case | 8,415 hashes → **1,277,498 CU**, under the 1,400,000 maximum; the client must request it with `SetComputeUnitLimit` |
| typical | `S` averages 4,080: about 4,080–5,100 hashes, 0.70–0.83 M CU |
| failures | a bad signature runs the full verify, so it costs the same as a spend with that digest (same bound); every other refusal costs under 500 CU |

The worst-case bound comes from the code, not from a sample: every one of the 34 × 255 chain iterations runs, and only the number that hash varies. It is never measured directly, because a digest with `S ≥ 7,936` cannot be ground out.

The proof library: 22 modules, about 3,400 lines of AnTT, 314 declarations (the SOL vault and the token vault).

## Tests

`.github/workflows/build.yml` builds the ELF from the proved source with `antt nf` (`tools/emit`) and prints its sha256. It then runs 24 LiteSVM steps (`tools/harness`, Rust) with signatures from `tools/wots.py`: init, re-init, deposits, valid spends, flipped bits, a changed amount, recipient or next commitment, replays, an old key, a non-vault account, the rent floor, wrong lengths. Every step must give the exact expected result.

## Token vaults

A second program, `coldtokens`, holds SPL tokens (USDC or any classic SPL token, and Token-2022 tokens) under the same rule: they move only with a WOTS signature. It is built from the same proof library and proved the same way, down to its bytes (`cold.TokCert.coldtokens`, rules T-a to T-g and T-c2 in `cold.TokRules`). The SOL vault above is not changed: same program, same bytes, same theorems.

* The vault is a 56-byte account owned by `coldtokens` (magic `coldtkv1`, counter, commitment, PDA bump). Its token accounts belong to the PDA of seeds `[vault, bump]`, which only `coldtokens` can sign for. Deposits are plain SPL transfers.
* A token spend (op 1) checks a WOTS signature of `SHA-256("coldtok1" ‖ vault ‖ mint ‖ source ‖ destination ‖ amount ‖ next commitment ‖ counter)`, with the SOL vault's verifier, stores the next commitment and counter + 1, then makes one CPI: `TransferChecked` on the classic Token program or Token-2022, signed by the PDA. Any other program in that place is refused.
* Token-2022: the vault sends exactly the signed amount; a transfer-fee token delivers that amount minus its fee; transfer-hook and non-transferable tokens cannot be spent (nothing changes). **A token whose mint has a permanent delegate can be moved out of the vault by that delegate without a signature**; no vault can prevent this, so a wallet should warn before such a deposit (docs/TOKENS.md).
* New trusted hypotheses: `HostCpi` (the `sol_invoke_signed_c` syscall follows Agave's C ABI and CPI rules, or aborts) and `TokenCallee` (the callee is svm-antt's Token model, or for Token-2022 does what `cold.TokRules.Spec22` states). PDA signing is not modelled.
* `coldtokens.so`: 84,424 bytes, sha256 `771b45e9fad91ad8a92566929ab0f10f861296d8c69aa03890f7b4e8a6a9a0de`. Tested in LiteSVM with real SPL and Token-2022 mints (66 steps). A token spend is 1,265 bytes, over the legacy 1,232-byte limit: it needs the v2 transaction format (Edgenet) or a v0 transaction with an address lookup table.

The design, every theorem and the full trusted base are in [`docs/TOKENS.md`](docs/TOKENS.md).

## Live on Edgenet

Coldrattle is deployed on [Edgenet](https://edgenet.solana.com), a Solana test network that runs sBPF v3, at `HmG7PP338D3NUQJ2oZkiGgtdH6onGAZgxoEFadWBT8up`. The onchain bytes have the sha256 above. In the same run, a real vault was created, initialized and funded, then paid out twice with WOTS signatures, and a replayed spend was refused. A throwaway ML-DSA-44 key (a SIMD-0759 typed signer) paid for and signed every transaction, the deploy included. The vault's own ed25519 key signed only create and init; the funds left the vault only on WOTS signatures. The program ID, every txid, the compute units and the balances are in [`evidence/edgenet/README.md`](evidence/edgenet/README.md). The workflow is `.github/workflows/deploy-edgenet.yml`.

An earlier build of the token vault, classic SPL tokens only (sha256 `5446ad21…c695`), is deployed next to it at `DLSGZXT4NpT1SWVp7579VxQFSiw2bwDRhV9QPtH8T8zV`. A live run made a test mint, deposited 600 tokens into a vault, paid out 100 and 250 tokens on WOTS signatures through the Token program, and refused a replay: [`evidence/edgenet/TOKENS.md`](evidence/edgenet/TOKENS.md).

Edgenet SOL comes from airdrops, and the network is expected to be wiped around 2026-12-24. Devnet and mainnet do not run sBPF v3 programs yet.

## Check it yourself

Nothing needs to run locally. The two workflows pin Rattle (`3237c149…`) and svm-antt (`4011cc5b…`), build `antt`, and run:

```
antt check --no-cache --goals src            # every theorem
antt nf --whole src/Elf.antt coldElf         # the deployable bytes
antt nf --whole src/TokElf.antt tokElf       # the token vault's bytes
```

## Layout

| path | what |
|---|---|
| `src/Lang.antt` | CProg: svm-antt's `Prog` plus `sha`, its semantics `execC`, its compiler `compileC` |
| `src/ShaBlock.antt`, `CorrectC.antt`, `CompileC.antt` | the compiler proof |
| `src/Wots.antt` | the signature scheme (the spec) |
| `src/Vault.antt` | the vault program |
| `src/Chain.antt`, `Block.antt`, `Verify.antt`, `Fold.antt` | the verifier computes the spec's public key |
| `src/Inv.antt`, `Spend.antt`, `Rules.antt` | what a successful run implies; the rules |
| `src/Cert.antt` | the bytes-level certificate |
| `src/Elf.antt` | the deployable file |
| `src/CpiBlock.antt` | the proved `cpi` statement (`HostCpi`) |
| `src/TokVault.antt`, `TokSpend.antt`, `TokRules.antt`, `TokCert.antt`, `TokElf.antt` | the token vault: program, spend, rules, certificate, file |
| `tools/` | ELF emitter, WOTS reference (Python), LiteSVM harness (Rust), Edgenet demos (`tools/edgenet/demo.mjs`, `demo-tokens.mjs`) |
| `evidence/edgenet/` | the Edgenet deployments and live vaults (SOL: README.md, tokens: TOKENS.md): IDs, txids, compute units, balances |

## Credits

* svm-antt by toly: the machine model, `Prog`, the compiler and its proof, the ELF writer, and the LiteSVM harness this one starts from.
* Rattle and AnTT by Anthropic: the language and the proof checker.

## License

Apache-2.0. See `LICENSE` and `NOTICE`.
