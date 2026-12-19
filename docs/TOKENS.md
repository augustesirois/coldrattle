# Token vaults: design

Status: design, written before the code. This file says what is built, what is proved and what is trusted.

## Goal

A vault for SPL tokens (USDC and any other classic SPL token) whose tokens move only with a Winternitz one-time signature (WOTS), proved in AnTT down to the sBPF bytes like the SOL vault, and running on Edgenet.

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
| `[0, 8)` | magic `coldtok1` (different from the SOL vault's `coldvlt1`) |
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
| 5 | Token program `TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA` | |

Data, 857 bytes, the same layout as the SOL spend: `1 ‖ amount (u64) ‖ next commitment (32) ‖ signature (34 × 24)`.

The program, in order:

1. Checks: data length 857, at least 6 accounts, the vault is owned by this program, is 56 bytes, has the magic, is writable; the source and destination are writable and different; account 5 is the classic Token program (its four 64-bit words compared with constants; Token-2022 is refused); the counter is not `2^64 − 1`; the next commitment differs from the stored one (error 13, as in the SOL vault).
2. Message: `M = SHA-256("coldtok1" ‖ vault ‖ mint ‖ source ‖ destination ‖ amount ‖ next commitment ‖ counter)`, 184 bytes.
3. Verify: the 34 WOTS chains, the same code as the SOL vault (`verifyP`), against the stored commitment (error 14 on a bad signature).
4. Effects on the vault: counter + 1, commitment := next.
5. CPI, signed by the authority PDA: Token `TransferChecked` (tag 12) with accounts `[source (w), mint, destination (w), authority (signer)]` and data `12 ‖ amount ‖ decimals`. The decimals byte is read from the mint account (offset 44), so it always matches. The CPI's seeds are `[vault key, vault byte 48]`.

If the Token program refuses (wrong mint, the source is not owned by the authority, not enough tokens, frozen account), the whole transaction fails, and the counter and commitment do not change.

**Domain separation.** A SOL spend signs a message with tag `coldrat1`; a token spend signs tag `coldtok1` and a different field list. The two programs own different vault accounts, every WOTS chain step hashes the vault's address, and each program checks that the vault is owned by itself. So a SOL signature cannot be used as a token signature, or the other way round.

**The wallet must use a different WOTS seed for each vault.** At digit 0 a WOTS signature reveals the chain's secret start value, which does not depend on the vault. Two vaults built from the same seed would leak each other's keys.

**Transaction size.** A token spend lists 6 accounts plus the fee payer and the compute-budget program. As a legacy transaction it is about 1,265 bytes, over the 1,232-byte limit. On Edgenet the v2 transaction format (up to 4,096 bytes) is used, as for the SOL vault. On clusters with only the old formats, a client would put the Token program, the mint and the compute-budget program in an address lookup table (a v0 transaction).

## What is proved

As for the SOL vault, statements are about `runC S e tokens db`, the program's result on instruction `e.ix` and accounts `db`. Planned theorems (module `cold.TokRules`):

| rule | in plain words |
|---|---|
| T-bytes | The sBPF code `compileC tokens` (the `.text` of the deployed file) halts on every input meeting svm-antt's hypotheses. It either returns 0 with exactly the accounts `runC` computes (and those obey the rules below), or returns `runC`'s error code, or the transaction is aborted inside the CPI (then the runtime reverts everything). |
| T-a | A token spend succeeds only if `wotsOk` accepts the signature, against the stored commitment and at the stored counter, on exactly (vault, mint, source, destination, amount, next commitment, counter). |
| T-b | On success the result is: the vault's counter + 1 and commitment := next, then exactly one CPI: program = the classic Token program, instruction `TransferChecked(amount, decimals)` on `[source (w), mint, destination (w), authority (signer)]`, with Agave's CPI boundary (`svm.Cpi.invoke`). With the Token model: the source's token amount drops by exactly `amount`, the destination's rises by exactly `amount`, and every other account is unchanged. |
| T-c | A failed run changes nothing. |
| T-d | No re-init; a spend needs an initialized vault. |
| T-e | A spend raises the counter by exactly 1 and stores a commitment different from the old one, so a signed message is never accepted twice. |
| T-f | The program never moves lamports: on any success every account keeps its lamports. |
| SOL unchanged | `cold.Vault.vault` and its ELF are untouched (same sha256), and `cold.Cert.coldrattle` and rules a–f are re-checked with their old statements. |

## What is trusted (new)

| part | what is trusted |
|---|---|
| `HostCpi` | The `sol_invoke_signed_c` syscall either aborts the transaction, or reads the request from memory the way Agave's C ABI lays it out (svm-antt's `svm.Runtime.CpiDecode.decodeC`), runs it with Agave's CPI account rules (`svm.Cpi.invoke`), writes the resulting accounts back into the input region, sets r0 = 0 and changes nothing else. Like `HostSha`, it is stated once, as a hypothesis on the host. That the compiled code lays the request out right is proved (svm-antt's `cpPre-ok` and `dec-ok`), not trusted. |
| Token program | A CPI to the classic Token program behaves as svm-antt's model `svm.Spl.tokenProgram` (TransferChecked; other instructions are not used). The model's checks follow SPL's, but their order and error codes are not checked against SPL. |
| PDA signing | As in svm-antt, PDA derivation is not modelled: the CPI's signer is the account marked signer in the metas. Agave grants that flag only to the PDA of the CPI's seeds, which are `[vault key, bump]` in the program text. |
| abort | A CPI the runtime refuses ends the theorem's run as "aborted"; that the runtime then reverts the whole transaction is Agave's rule, not proved here. |

Everything in the SOL vault's trusted base (AnTT, svm-antt's model, `WfX`, `CfgOk`, `HostOk`, `HostSha`, the abstract SHA-256, the ELF writer) is trusted here too.

## How the compiler proof grows

`cold.Lang.CProg` gets one more statement, `cpi pid metas data seeds`. Its semantics is svm-antt's Prog `invoke`, and it compiles to svm-antt's `cpInvoke` (the SolInstruction, metas, infos, data and seeds written into the frame, then `sol_invoke_signed_c`). Its proof `cold.CpiBlock.cp-cpi` is svm-antt's `cpPre-ok` (the code before the syscall), then the syscall under `HostCpi`, using svm-antt's `dec-ok` and `cix-eq` to show the decoded request is exactly the Prog invoke's.

The compiler theorem's failure case gets a third outcome, "aborted", which can only happen in a program that contains a `cpi` (`hasCpi p ≡ true`). The SOL vault has none (`refl`), so its certificate keeps its old statement and needs no new hypothesis. Loop bodies may not contain a `cpi` (`wfC`).

## Tests

* LiteSVM (CI only): a real mint, the authority's token account, init, token deposit, token spend, replay refused, a changed amount / destination / mint / source refused by the signature check, a wrong Token program id refused, Token-2022 refused, a source not owned by the authority refused by the Token program, the SOL vault scenario unchanged, and randomized spends checked against a Python reference (`tools/wots.py`).
* Edgenet (only after the user says yes): deploy `coldtokens` under a new program id, create a test mint, deposit, token spend, refused replay; evidence in `evidence/edgenet/`.

## Out of scope

* Token-2022 (refused by the program-id check). Its transfer has extensions (fees, hooks) that need a different model.
* SOL in a token vault. The token vault account only holds its rent; SOL goes in a SOL vault.
* A wallet UI. See the report for what the wallet would need.
