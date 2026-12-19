# Token vaults: design

Status: built and proved (branch `tokens`). This file was written before the code as the design; it now says what is built, what is proved and what is trusted.

## Goal

A vault for SPL tokens (USDC and any other classic SPL token, and Token-2022 tokens) whose tokens move only with a Winternitz one-time signature (WOTS), proved in AnTT down to the sBPF bytes like the SOL vault, and running on Edgenet.

## Decision: a second program, not a new op in the SOL vault

The token vault is a separate program, `coldtokens`, built from the same proof library. The SOL vault program (`cold.Vault.vault`) is not changed.

Why:

* **The SOL vault stays byte-identical.** Its ELF keeps the sha256 `d7336a3f…c6e4`. The live program `HmG7PP33…T8up` and the wallet at coldrattle.xyz, which checks that hash, are not affected.
* **The SOL vault's theorems keep their exact statements.** `cold.Cert.coldrattle` and rules a–f are re-checked as they are. Adding a token op to the same program would change what "a success" means in every SOL rule (a success could then also be a token spend), so each rule would have to be restated and re-proved.
* **The proofs stay simplest.** The token program reuses the verifier (`verifyP`) unchanged, with its proof `cold.Spend.verify-ok`, because the token spend keeps the SOL spend's data layout (the signature at the same offset, the same length). Only the checks, the message and the effects are new.
* **One more deployment.** This is the cost: a new program id on Edgenet. The wallet would add it as a second program.

## Accounts

The token vault reuses the SOL vault's shape: a 56-byte account owned by `coldtokens`.

| bytes | field |
|---|---|
| `[0, 8)` | magic `coldtkv1` (different from the SOL vault's `coldvlt1`; the signed message's tag is `coldtok1`) |
| `[8, 16)` | counter, u64 LE |
| `[16, 48)` | commitment (the WOTS public key, 32 bytes) |
| `[48, 56)` | bump of the authority PDA, u64 LE (only its low byte is a seed) |

**The authority.** The vault's token accounts are owned (in the SPL sense) by a program-derived address:

```
authority = PDA(seeds = [vault address (32 bytes), bump (1 byte)], program = coldtokens)
```

The vault account itself cannot sign a CPI: after init its ed25519 key has no power. The PDA can, and only `coldtokens` can sign for it, with exactly these seeds. So tokens owned by the authority of vault V move only when `coldtokens` runs a spend on vault V.

**Deposits** are plain SPL transfers into a token account owned by the authority, for example the authority's associated token account (created with `allowOwnerOffCurve`). The program is not involved.

## Instructions

### op 0, init

Accounts `[vault: signer, writable]`. Data, 41 bytes: `0 ‖ commitment (32) ‖ bump (u64)`.

Same checks as the SOL init (length, account count, signer, writable, owner = this program, data length 56, not yet initialized). Writes the magic, counter 0, the commitment and the bump.

### op 1, token spend

Accounts:

| # | account | |
|---|---|---|
| 0 | vault | writable |
| 1 | source token account | writable, owned by the authority |
| 2 | mint | |
| 3 | destination token account | writable |
| 4 | authority PDA | |
| 5 | token program: classic Token `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` or Token-2022 `TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb` | |

Data, 857 bytes, the same layout as the SOL spend: `1 ‖ amount (u64) ‖ next commitment (32) ‖ signature (34 × 24)`.

The program, in order:

1. Checks: data length 857, at least 6 accounts, the vault is owned by this program, is 56 bytes, has the magic, is writable; the source and destination are writable and different; account 5 is the classic Token program or Token-2022 (its four 64-bit words compared with constants; any other program is refused, error 15); the counter is not `2^64 − 1`; the next commitment differs from the stored one (error 13, as in the SOL vault).
2. Message: `M = SHA-256("coldtok1" ‖ vault ‖ mint ‖ source ‖ destination ‖ amount ‖ next commitment ‖ counter)`, 184 bytes.
3. Verify: the 34 WOTS chains, the same code as the SOL vault (`verifyP`), against the stored commitment (error 14 on a bad signature).
4. Effects on the vault: counter + 1, commitment := next.
5. CPI to account 5, signed by the authority PDA: `TransferChecked` (tag 12) with accounts `[source (w), mint, destination (w), authority (signer)]` and data `12 ‖ amount ‖ decimals`. The decimals byte is read from the mint account (offset 44), so it always matches. The CPI's seeds are `[vault key, vault byte 48]`.

If the token program refuses (wrong mint, the source is not owned by the authority, not enough tokens, frozen account, accounts of the other token program, and for Token-2022 a transfer hook or a non-transferable mint), the whole transaction fails, and the counter and commitment do not change.

The signed message does not name the token program. It does not need to: the source, destination and mint it names each belong to exactly one of the two programs, and the other one refuses them.

## Token-2022

The program accepts Token-2022 as the token program, and its tokens with any extensions. What the extensions do to a vault:

| extension | effect on a token vault |
|---|---|
| none, metadata pointer / metadata, immutable owner (associated token accounts), interest-bearing, and other display-only ones | Like a classic token: exactly the signed amount moves. |
| transfer fee | The vault sends exactly the signed amount; the destination receives it minus the fee the mint sets, which stays withheld in the destination account. |
| transfer hook | Refused: the spend passes no extra accounts, so Token-2022 fails the transfer and nothing changes. Such tokens can be deposited but not spent from this vault. |
| non-transferable | Refused by Token-2022, nothing changes. |
| **permanent delegate** | **The mint's permanent delegate can move the vault's tokens at any time without a WOTS signature.** This is how such mints work, and no vault program can stop it. The wallet should warn before a deposit of such a token. |
| freeze authority (classic tokens too) | The issuer can freeze the vault's token account; spends then fail until it is thawed. |


**Domain separation.** A SOL spend signs a message with tag `coldrat1`; a token spend signs tag `coldtok1` and a different field list. The two programs own different vault accounts, every WOTS chain step hashes the vault's address, and each program checks that the vault is owned by itself. So a SOL signature cannot be used as a token signature, or the other way round.

**The wallet must use a different WOTS seed for each vault.** At digit 0 a WOTS signature reveals the chain's secret start value, which does not depend on the vault. Two vaults built from the same seed would leak each other's keys.

**Transaction size.** A token spend lists 6 accounts plus the fee payer and the compute-budget program. As a legacy transaction it is about 1,265 bytes, over the 1,232-byte limit. On Edgenet the larger v2 transaction format is used, as for the SOL vault (there an ML-DSA-44 fee payer's signature alone takes 3,734 bytes). On clusters with only the old formats, a client would put the Token program, the mint and the compute-budget program in an address lookup table (a v0 transaction).

## What is proved

Every theorem below is admitted by `antt check` with no holes and no axioms (the library: 22 modules, 314 declarations). As for the SOL vault, statements are about `runC S e tokens db`, the program's result on instruction `e.ix` and accounts `db`, and assume account keys below 2^256 (`KeysOk`). Some rules also assume that the program's own id is neither token program's id (`NotToken e.ix.prog`, true for any deployment).

| rule | theorem | in plain words |
|---|---|---|
| T-bytes | `cold.TokCert.coldtokens` | The sBPF code `compileC tokens` (the `.text` of `coldtokens.so`) either halts or faults in its CPI. If it halts, it returns 0 with exactly the accounts `runC` computes, and those are an init or a token spend as below (`TokOutcome`), or it returns `runC`'s error code. A fault aborts the transaction (the runtime reverts everything). |
| T-a | `cold.TokRules.rule-T-a-signature` | A token spend succeeds only if `wotsOk` accepts the signature, against the stored commitment and at the stored counter, on exactly (vault, mint, source, destination, amount, next commitment, counter). |
| T-b | `cold.TokRules.rule-T-b-vault` | Whatever the callee does: the vault account ends with counter + 1 and the next commitment, keeps its owner, and loses no lamports (Agave's CPI boundary, `svm.Cpi.invoke`). |
| T-c | `cold.TokRules.rule-T-c-tokens` | When account 5 is the classic Token program: the source token account loses exactly `amount` tokens and the destination gains exactly `amount`. Both are Token accounts, the source holds the signed mint (account 2), and its owner field is account 4 (the authority). Every account other than the vault, the source and the destination is unchanged. |
| T-c2 | `cold.TokRules.rule-T-c-token2022` | When account 5 is Token-2022: the source token account loses exactly `amount`; the destination gains at least 0 and at most `amount` (exactly `amount` unless the mint sets a transfer fee). Both are Token-2022 accounts, and the source holds the signed mint. Every account other than the vault, the source and the destination is unchanged. |
| T-d | `cold.TokRules.rule-T-d-failure` | A failed run changes nothing: the runtime's commit keeps the accounts. |
| T-e | `cold.TokRules.rule-T-e-no-reinit`, `rule-T-e-spend-needs-init` | A success on an initialized vault was a spend, never an init. A spend needs an initialized vault. |
| T-f | `cold.TokRules.rule-T-f-counter` | A spend raises the counter by exactly 1 and stores a commitment different from the old one, so a signed message is never accepted twice. |
| T-g | `cold.TokRules.rule-T-g-spend-lamports`, `rule-T-g-init-lamports` | No lamports move: after a token spend (with either token program as the callee) or an init, every account keeps its lamports. |
| SOL unchanged | `cold.Cert.coldrattle`, `cold.Rules.*` | The SOL vault program and its ELF are untouched (sha256 `d7336a3f…c6e4`); its certificate and rules a–f are re-checked with their old statements. |

Behind them:

* `cold.TokRules.tokens-ok`: any success is an init (`TInitOk`: every check passed, `db' = TInited e db`) or a token spend (`TokSpendOk`: every check passed, the signature verified, and `db'` is the result of `svm.Cpi.invoke` of the `TransferChecked` instruction `TIx` on the updated vault `Upd e db C`).
* `cold.TokSpend.spendT-ok`, `checksT-ok`, `msgT-ok`, `cpiT-ok`: the spend, step by step. The verifier is the SOL vault's, with its proof `cold.Spend.verify-ok`, unchanged.
* `cold.CpiBlock.cp-cpi`: the compiled `cpi` statement is correct under `HostCpi`. `cold.CompileC.compileT-ok`: the compiler theorem with the third outcome, "faulted", possible only in a program that contains a `cpi`.
* `cold.TokSpend.progChk-ok`: account 5 is the classic Token program or Token-2022.
* `cold.TokCert.keepsT`: the token callee keeps every account's length, owner, executable flag and lamports, which the compiler theorem needs from the callee.

## What is trusted (new)

| part | what is trusted |
|---|---|
| `HostCpi` | The `sol_invoke_signed_c` syscall either aborts the transaction, or reads the request from memory the way Agave's C ABI lays it out (svm-antt's `svm.Runtime.CpiDecode.decodeC`), runs it with Agave's CPI account rules (`svm.Cpi.invoke`), writes the resulting accounts back into the input region, sets r0 = 0 and changes nothing else. Like `HostSha`, it is stated once, as a hypothesis on the host. That the compiled code lays the request out right is proved (svm-antt's `cpPre-ok` and `dec-ok`), not trusted. |
| Token model | svm-antt's `svm.Spl.tokenProgram` models TransferChecked (other instructions are not used). The model's checks follow SPL's, but their order and error codes are not checked against SPL. |
| PDA signing | As in svm-antt, PDA derivation is not modelled: the CPI's signer is the account marked signer in the metas. Agave grants that flag only to the PDA of the CPI's seeds, which are `[vault key, bump]` in the program text. |
| `TokenCallee` | Invoked as Token-2022, the callee does what `cold.TokRules.Spec22` states for a successful TransferChecked (the source and destination belong to it, the mint is the source's, the source loses exactly the amount, the destination gains at most the amount, no other account changes) and keeps every account's length, owner and lamports. Invoked as anything else, it is the classic Token program as svm-antt models it (`svm.Spl.tokenProgram`). The program only ever invokes account 5 after checking it is one of the two. Rules T-c, T-c2 and T-g and the certificate use it; T-a, T-b, T-d, T-e and T-f hold for any callee. The Token-2022 part is a written statement, not a model of the program's code: Token-2022 is not modelled in svm-antt. Its owner check is stated without the delegate cases, so T-c2 does not claim the source's owner is the authority. |
| abort | A CPI the runtime refuses ends the theorem's run as "faulted"; that the runtime then reverts the whole transaction is Agave's rule, not proved here. |

Everything in the SOL vault's trusted base (AnTT, svm-antt's model, `WfX`, `CfgOk`, `HostOk`, `HostSha`, the abstract SHA-256, the ELF writer) is trusted here too.

## How the compiler proof grows

`cold.Lang.CProg` gets one more statement, `cpi pid metas data seeds`. Its semantics is svm-antt's Prog `invoke`, and it compiles to svm-antt's `cpInvoke` (the SolInstruction, metas, infos, data and seeds written into the frame, then `sol_invoke_signed_c`). Its proof `cold.CpiBlock.cp-cpi` is svm-antt's `cpPre-ok` (the code before the syscall), then the syscall under `HostCpi`, using svm-antt's `dec-ok` and `cix-eq` to show the decoded request is exactly the Prog invoke's.

The compiler theorem's failure case gets a third outcome, "faulted" (the transaction is aborted), which can only happen in a program that contains a `cpi` (`hasCpi p ≡ true`). The SOL vault has none (`refl`), so its certificate keeps its old statement and needs no new hypothesis. Loop bodies may not contain a `cpi` (`wfC`).

## Tests

* LiteSVM, in CI (`build.yml`, `tools/wots.py scenario-tokens`, `tools/harness`): 66 steps on real SPL mints (a 6-decimal "usdc" and a 9-decimal "other") and Token-2022 mints, loaded with LiteSVM's own Token and Token-2022 programs. Init, a wrong init length, re-init; SPL deposits to the authority's token accounts; token spends of both mints from one vault, a zero-amount spend; a flipped signature bit, a changed amount / destination / mint / source / next commitment, another key's signature and a SOL-vault signature over the same fields, all refused by the signature check (error 14); a fake token program refused (15); Token-2022 named for classic accounts and the classic program named for Token-2022 accounts, each refused by that program; source = destination, key reuse, a wrong length, a read-only source, 5 accounts, a vault of another program; a wrong authority refused by the runtime (`PrivilegeEscalation`); the Token program's own refusals (wrong owner, insufficient funds, wrong mint); replays refused; then 24 random spends (seed 20261219) checked against the Python reference model. Token-2022: a deposit with TransferChecked; spends from a plain mint (into a 165-byte account) to a 170-byte associated-style account, from a metadata-pointer mint, and from a 1% transfer-fee mint (1,000,000 sent, 990,000 received); a transfer-hook mint and a non-transferable mint refused with the counter unchanged; a permanent-delegate mint, where a spend works and the delegate then moves the vault's tokens without a signature. The SOL vault's 24-step scenario still runs unchanged on its unchanged ELF.
* Numbers: `coldtokens.so` is 84,424 bytes, sha256 `771b45e9fad91ad8a92566929ab0f10f861296d8c69aa03890f7b4e8a6a9a0de`. A token spend is 1,265 bytes as a legacy transaction (the harness allows it up to 4,096 bytes, the size of the newer transaction formats) and uses about 0.70–0.83 M compute units, like a SOL spend (the verifier dominates).
* Edgenet: the earlier, classic-only build (83,776 bytes, sha256 `5446ad21…c695`) is deployed as `DLSGZXT4NpT1SWVp7579VxQFSiw2bwDRhV9QPtH8T8zV`, with a live vault, a test mint, two token spends and a refused replay: [evidence/edgenet/TOKENS.md](../evidence/edgenet/TOKENS.md).

## Out of scope

* Token-2022 transfer hooks (the spend would need to pass the hook's accounts) and confidential transfers.
* SOL in a token vault. The token vault account only holds its rent; SOL goes in a SOL vault.
* A wallet UI. See the report for what the wallet would need.
