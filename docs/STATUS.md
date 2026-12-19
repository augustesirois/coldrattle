# Status

Last updated 2026-12-19.

| milestone | state | evidence |
|---|---|---|
| M1: CI checks a proved `sha` block | done | `cold.ShaBlock.cp-sha`, `cold.CompileC.compileC-ok` |
| M2: WOTS spec, the program, the compile theorem | done | `src/Wots.antt`, `src/Vault.antt` (`vault-wf`), `src/Elf.antt` (`coldElf`) |
| M3: the vault rules, no holes, no axioms | done | `cold.Rules.rule-a-signature` … `rule-f-init`, `cold.Cert.coldrattle` |
| M4: LiteSVM tests with offchain signatures, reproducible ELF hash | done | 24 of 24 steps; `coldrattle.so` sha256 `d7336a3f…c6e4` |
| M5: docs | done | `README.md` |
| M5 stretch: devnet deploy | blocked by devnet: its sBPF v3 feature is inactive | `deploy-devnet.yml`, run 50465792589 |
| Edgenet deploy and live vault | done (Edgenet is a test network, wiped around 2026-12-24) | `deploy-edgenet.yml`, run 50467293323; program `HmG7PP33…T8up`; `evidence/edgenet/README.md` |

Green runs on commit `9851a41`:

* check: https://github.com/augustesirois/coldrattle/actions/runs/50465174293 (217 declarations admitted, 0 not, 0 with holes)
* build: https://github.com/augustesirois/coldrattle/actions/runs/50465174305 (24 of 24 LiteSVM steps)

## Open

* **Devnet does not run sBPF v3 yet.** The feature `BUwGLeF3Lxyfv1J1wY8biFHBB2hrk2QhbNftQf3VV3cC` (SIMD-0178, SIMD-0179, SIMD-0189) is inactive on devnet; SBPFv1 and v2 are active (https://github.com/augustesirois/coldrattle/actions/runs/50465792589). svm-antt's ELF writer emits strict v3 only, so the CLI refuses the file before sending anything; no SOL was spent. `deploy-devnet.yml` checks the feature first and deploys once it is active, with the deployer key as upgrade authority, then compares the onchain bytes with the local build.

* **`HostSha` stays a hypothesis.** svm-antt models `sol_sha256` in its runtime host (`svm.Runtime.Sys.sha256` inside `svm.Runtime.sBPFHost.rtHost`). That host hashes the raw stack cells, `take l (drop o m.stack)`. `HostSha` hashes the bytes as the machine's 64-bit loads see them, `le l (rd l m.stack o)`. The two agree when every stack cell holds a value below 256. That is true in every reachable state: the stack starts zeroed, and stores and syscalls write bytes. But svm-antt's simulation relation (`Frm` in `svm.sBPF.Sim`) does not carry that fact. So discharging `HostSha` against `rtHost` needs a byte-range invariant proved across svm-antt's whole compiler chain, which is not possible with svm-antt pinned and unmodified. The compiler chain's own hosts (`stdHost`, `HostOk`) have no sha at all.
* **The strict chain.** Upstream svm-antt now has a strict chain with compute-unit-bounded halting (`CorrectS.antt`). Coldrattle stays pinned at `4011cc5`. Moving to it would put a proved CU bound inside the theorem, instead of the measured linear model in the README.
* **The ELF wrapper is trusted**, as in svm-antt. The theorem is over the instruction list. The file is tested by LiteSVM loading it.
* **No client yet.** `tools/wots.py` signs test spends from a public seed. A wallet needs real seed handling, counter tracking, and a hard rule against signing twice at one counter.
* **Not audited.**
