# Coldrattle token vault on Solana Edgenet

Edgenet is a Solana test network (sBPF v3, SIMD-0759 v2 transactions, airdropped SOL). **It is expected to be wiped around 2026-12-24**, and every address below will then be gone. The SOL vault's run is in [README.md](README.md); this program sits next to it at its own address.

One manual run of `.github/workflows/deploy-edgenet.yml` with `program = coldtokens`, on commit `00aa7f0`:
https://github.com/augustesirois/coldrattle/actions/runs/50487594083

The run built `coldtokens.so` from the proved source (`src/TokElf.antt`), checked its sha256 against the top-level README, deployed it, verified the onchain bytes, and ran a live token vault with a test mint. A throwaway ML-DSA-44 typed signer, made in the runner by typedsigner and deleted at the end, paid for and signed every transaction, the deploy included.

## The program

| | |
|---|---|
| program id | `DLSGZXT4NpT1SWVp7579VxQFSiw2bwDRhV9QPtH8T8zV` (createWithSeed(deployer, "coldtokens", loader v3)) |
| ProgramData | `vfpL7KnUcKAnJBvmRaCUiUojiVYGitDhm5y79ybjSHN` (167,597 bytes: 45-byte header + maxDataLen 167,552) |
| upgrade authority | `4pXyBdKZx3Cc5Cc8FQULQkxVRiKSWQyPmmoNJFX1sK7S` (the same as the SOL vault), handed over in `a775af6766e1bdc0fe84849eccf5ab5349142677e993c8d03cb49d32fd40fac3` |
| deployer and payer | `Rp68cnQ7sgY4XAix4AZqjwxGji9prrqiGV8gZSupUyr` (ML-DSA-44, throwaway) |
| last deploy slot | 766,885 |
| local `.so` sha256 | `5446ad216fcf9db168f0e1d597c20596e47b228e4f297bf6176e9be8658ec695` (83,776 bytes), the same as in the top-level README |
| onchain sha256 | `5446ad216fcf9db168f0e1d597c20596e47b228e4f297bf6176e9be8658ec695`: ProgramData after its 45-byte header, first 83,776 bytes; the other 83,776 bytes are zero |

The deploy took 22 v2 transactions; their txids are in the run's job summary.

## The live token vault

Script: `tools/edgenet/demo-tokens.mjs`. WOTS keys and signatures came from `tools/wots.py` with a fresh random seed that was never printed.

| | |
|---|---|
| vault | `2sXL63KhY32v8F2CgLdWWZo3n7rKEHiqXiY9xqdvbhBD` (56 bytes, owner coldtokens; its Ed25519 key signed only create and init) |
| authority PDA | `8hyjo4jhGJjA4kwAtk4j61xK6t7jxZ4pDRrrhKSUu1H1` = PDA([vault], coldtokens), bump 255 |
| test mint | `AwsxeiGcDVs1FpeSnpUXqZybNo5qSWLrKrZekRfNbDG3` (classic Token program, 6 decimals, 1,000 tokens minted) |
| vault's token account | `CiYr3ZNZHCpXhsYoUf8LeQTioWjbRWbjWzfXNDtFzg7g` (owner: the PDA) |
| funder's token account | `AR7LrA7pThWF5LdnJ3UHrLY8sjd7FS26VBXvvmuMR9RY` |
| recipient 0 | wallet `4EtL5K3drvGg9aqd8uGQx3NtZxtx5JcwvFWkVKQaPj5z`, token account `9S5TEaNbdpsxCuFDyAwY1bEKwigZEjes8cv3W37WTrtZ` |
| recipient 1 | wallet `8FxcYFCgDN6kXFKwbZsc4pmAYzVe3RZLm3dwxChuAaJV`, token account `CLD7cFM2LMJ3cis3icZpTLPvNKJTKFzDJqrdXYVBWCzD` |

| # | step | txid | slot | bytes | CU used | fee (lamports) | result |
|---|---|---|---:|---:|---:|---:|---|
| 1 | create the test mint (System CreateAccount 82 B + InitializeMint2, 6 decimals) | `c31a42716dc631555fbbbc0a0947be10f149797a038623ebf51d9867ba626311` | 766911 | 4075 | 352 | 10000 | ok |
| 2 | create token account "funder" (owner funder) | `ccea762c354384575419bea650abf30605ff18ba7a813d39e70f31db121c64aa` | 766918 | 4106 | 383 | 10000 | ok |
| 3 | create token account "vault" (owner the vault PDA) | `3d75ca9661398db5b03d7c2792503f75b41b6173706e9ca673294601388e39dd` | 766925 | 4106 | 383 | 10000 | ok |
| 4 | create token account "r0" (owner r0) | `818fdbab74b37967c43975342decae5e8166df683f23402c4748ede1b02fa3f0` | 766931 | 4106 | 383 | 10000 | ok |
| 5 | create token account "r1" (owner r1) | `51ff987f16c91b72c3d4d6521cc8d1dfb0d74227fd5eb0eee60547fd925422b5` | 766934 | 4106 | 383 | 10000 | ok |
| 6 | mint 1,000 tokens to the funder | `369417875b74b5b44c307b60acdc735dcfeda3e526e33fc9e2fe32713bb56a92` | 766941 | 4025 | 120 | 10000 | ok |
| 7 | create vault account (System CreateAccount, 56 B, owner = coldtokens) | `69149dd9c9909937bfa7abd939e1f49032bf09ddba2c21b7e858c4e58a93158a` | 766947 | 4003 | 150 | 10000 | ok |
| 8 | init (op 0): counter 0, commitment C0, PDA bump | `dd3fc42f10b832300fad4106d36e6c82173b491cbc890beeee0faf666d214bd4` | 766950 | 3991 | 285 | 10000 | ok |
| 9 | deposit 600 tokens (SPL Transfer to the PDA-owned token account) | `611b9a056e99e081ac65518eb518db6bba725a28b543c9af4baa0e748185686f` | 766957 | 4025 | 76 | 10000 | ok |
| 10 | token spend 0 with Token-2022 as the token program (simulated) | (simulated, not sent) | - | - | 309 | - | `{"InstructionError":[0,{"Custom":15}]}` |
| 11 | token spend: 100 tokens at counter 0 (WOTS signature, CPI TransferChecked), next C1 | `de7f5ce65faa71fcb645a5ad66d50e250f0839e4ee823a7e223e78fb470e7f9a` | 766962 | 4907 | 731971 | 5000 | ok |
| 12 | replay token spend 0 (simulated) | (simulated, not sent) | - | - | 418 | - | `{"InstructionError":[0,{"Custom":13}]}` |
| 13 | replay token spend 0 (sent; refused onchain, Custom 13) | `220efa3433466480e28d210e17683f6046f8757eaed9d3d8df11b9919e655ccd` | 766967 | 4907 | 418 | 5000 | `{"InstructionError":[0,{"Custom":13}]}` |
| 14 | old counter-0 signature, next commitment changed (simulated) | (simulated, not sent) | - | - | 730638 | - | `{"InstructionError":[0,{"Custom":14}]}` |
| 15 | counter-1 signature for recipient 0, sent to recipient 1 (simulated) | (simulated, not sent) | - | - | 662298 | - | `{"InstructionError":[0,{"Custom":14}]}` |
| 16 | token spend: 250 tokens at counter 1 (WOTS signature), next C2 | `7c48b0d9e32b0c866de76ff63e6794c134ab0d17a9eca68a9642786638225c42` | 766973 | 4907 | 663631 | 5000 | ok |

Errors: 13 = the "next" commitment equals the stored one (a replay), 14 = bad WOTS signature, 15 = the token program account is not the classic Token program.

A token spend on Edgenet is 4,907 bytes, most of it the ML-DSA-44 fee payer's 3,734-byte signature; it uses 0.66–0.73 M CU (the WOTS verifier dominates; the CPI to the Token program is small).

## Final state

| token account | tokens |
|---|---:|
| funder | 400 |
| vault (PDA) | 250 |
| recipient 0 | 100 |
| recipient 1 | 250 |

The script read every token balance and the vault's 56 data bytes back after each step, and each matched exactly. After the run, `getTokenAccountBalance` on the vault and both recipients and `getAccountInfo` on the vault (owner coldtokens, data starting `coldtkv1`, counter 2) were checked again from outside the runner and matched.
