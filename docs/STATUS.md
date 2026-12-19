# Status

Last updated 2026-12-19.

| milestone | state | evidence |
|---|---|---|
| M1: CI checks a proved `sha` block | done | `cold.ShaBlock.cp-sha`, `cold.CompileC.compileC-ok` |
| M2: WOTS spec, the program, the compile theorem | done | `src/Wots.antt`, `src/Vault.antt` (`vault-wf`), `src/Elf.antt` (`coldElf`) |
| M3: the vault rules, no holes, no axioms | done | `cold.Rules.rule-a-signature` … `rule-f-init`, `cold.Cert.coldrattle` |
| M4: LiteSVM tests with offchain signatures, reproducible ELF hash | done | 24 of 24 steps; `coldrattle.so` sha256 `d7336a3f…c6e4` |
| M5: docs | done | `README.md` |
| M5 stretch: devnet deploy | workflow written (`deploy-devnet.yml`, manual run only) | see below |

Green runs on commit `9851a41`:

* check: https://github.com/augustesirois/coldrattle/actions/runs/50465174293 (217 declarations admitted, 0 not, 0 with holes)
* build: https://github.com/augustesirois/coldrattle/actions/runs/50465174305 (24 of 24 LiteSVM steps)

## Open

* **`HostSha` stays a hypothesis.** svm-antt models `sol_sha256` only in its runtime host (`svm.Runtime.Sys.sha256`, with compute-unit state `HS`). The compiler chain that `compileC-ok` builds on uses hosts with no state (`svm.sBPF.Host.stdHost`, which has no sha). To discharge `HostSha` the way svm-antt discharges `HostOk` (`stdHost-ok`), Coldrattle would need a model host with sha, plus a proof that it meets `HostSha`. Not done yet.
* **The strict chain.** Upstream svm-antt now has a strict chain with compute-unit-bounded halting (`CorrectS.antt`). Coldrattle stays pinned at `4011cc5`. Moving to it would put a proved CU bound inside the theorem, instead of the measured linear model in the README.
* **The ELF wrapper is trusted**, as in svm-antt. The theorem is over the instruction list. The file is tested by LiteSVM loading it.
* **No client yet.** `tools/wots.py` signs test spends from a public seed. A wallet needs real seed handling, counter tracking, and a hard rule against signing twice at one counter.
* **Not audited.**
